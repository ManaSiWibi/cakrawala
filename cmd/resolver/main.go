package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"log/slog"

	"github.com/cakrawala/internal/db"
	"github.com/cakrawala/internal/domain"
	"github.com/cakrawala/internal/geoip"
	"github.com/jackc/pgx/v5/pgconn"
)

type mxEntry struct {
	Host     string
	Priority int
	IPs      []netip.Addr
}

type nsEntry struct {
	Host string
	IPs  []netip.Addr
}

func main() {
	var (
		domainsFile = flag.String("domains", "domains.txt", "Path to file containing domains (one per line)")
		// 200 workers measured ~3.2-3.6x the throughput of 50 on cold domains; 400+
		// regresses (contention outweighs the added concurrency) and lengthens shutdown drain.
		workers        = flag.Int("workers", 200, "Number of worker goroutines")
		skipRecentDays = flag.Int("skip-recent-days", 0, "Skip domains processed within last N days (0 = process all)")
		onlyNew        = flag.Bool("only-new", false, "Only process domains that do not yet have the specified DNS record types")
		recordTypesStr = flag.String("record-types", "A,MX,NS,TXT", "Comma-separated DNS record types to consider for --only-new filtering (e.g., 'A,MX')")
		// Roughly half of a typical input file is dead domains, and they answer NXDOMAIN
		// quickly rather than timing out. Re-resolving a 2s run's 8054 unresolved domains
		// at 10s recovered only 2, so the shorter budget costs ~0.02% recall for ~1.7x throughput.
		dnsTimeout = flag.Duration("dns-timeout", 2*time.Second, "DNS resolution timeout per domain")
		dnsServer  = flag.String("dns-server", "", "Custom DNS server (e.g., 8.8.8.8:53, 1.1.1.1:53). Empty uses system default")
	)
	flag.Parse()

	// Setup logging
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)
	if *workers <= 0 {
		slog.Error("workers must be greater than zero")
		os.Exit(2)
	}
	if *skipRecentDays < 0 {
		slog.Error("skip-recent-days must not be negative")
		os.Exit(2)
	}
	if *dnsTimeout <= 0 {
		slog.Error("dns-timeout must be greater than zero")
		os.Exit(2)
	}

	ctx := context.Background()

	// Initialize database
	dbPool, err := db.NewPool(ctx)
	if err != nil {
		// Wrapped database errors may carry DSN material; do not log the error value.
		slog.Error("Failed to create database pool; check DATABASE_URL")
		os.Exit(1)
	}
	defer dbPool.Close()

	// Test database connection before proceeding
	slog.Info("Testing database connection...")
	if err := dbPool.HealthCheck(ctx); err != nil {
		// Do not log the error value: it may embed DSN or server diagnostics.
		slog.Error("Cannot connect to database; check DATABASE_URL and PostgreSQL status")
		os.Exit(1)
	}
	slog.Info("✓ Database connection successful")

	// Initialize GeoIP enricher
	enricher, err := geoip.NewEnricher()
	if err != nil {
		slog.Error("Failed to create GeoIP enricher", "error", err)
		os.Exit(1)
	}
	defer enricher.Close()

	// Read domains from file
	domains, err := readDomains(*domainsFile)
	if err != nil {
		slog.Error("Failed to read domains file", "error", err, "file", *domainsFile)
		os.Exit(1)
	}

	// Filter to only new domains if requested
	originalCount := len(domains)
	if *onlyNew {
		recordTypes := parseRecordTypes(*recordTypesStr)
		if len(recordTypes) == 0 {
			recordTypes = []string{"A", "MX", "NS", "TXT"}
		}
		domains, err = filterNewDomains(ctx, dbPool, domains, recordTypes)
		if err != nil {
			slog.Error("Failed to filter new domains", "error", err)
			os.Exit(1)
		}
		if len(domains) == 0 {
			slog.Info("No new domains to process", "original", originalCount)
			return
		}
	}

	// Drop recently-processed domains up front. The workers also carry a skipDays
	// check, but that one only fires after processDomain has already paid for the
	// full DNS resolution (A + MX + per-MX-host A + NS + TXT), which is the dominant
	// cost. Filtering here in one query means a skipped domain costs no DNS traffic
	// and no transaction at all.
	skipDays := *skipRecentDays
	preSkipped := 0
	if skipDays > 0 {
		domains, preSkipped, err = filterRecentlyProcessed(ctx, dbPool, domains, skipDays)
		if err != nil {
			slog.Error("Failed to filter recently processed domains", "error", err)
			os.Exit(1)
		}
		if len(domains) == 0 {
			slog.Info("No domains to process - all were resolved recently",
				"original", originalCount, "skip_recent_days", skipDays)
			return
		}
	}

	slog.Info("Starting resolver", "domains", len(domains), "workers", *workers, "only_new", *onlyNew, "record_types", *recordTypesStr)

	// Create worker pool
	domainChan := make(chan string, *workers)
	var wg sync.WaitGroup
	totalDomains := len(domains) + preSkipped
	stats := &statsCounter{total: int64(totalDomains), skipped: int64(preSkipped)}

	// Start workers
	if skipDays > 0 {
		slog.Info("Starting worker goroutines", "count", *workers, "skip_recent_days", skipDays)
	} else {
		slog.Info("Starting worker goroutines", "count", *workers)
	}
	// Create DNS resolver and cap outstanding DNS requests across all workers.
	dnsResolver := createDNSResolver(*dnsServer)
	dnsQuerySlots := make(chan struct{}, maxConcurrentDNSQueries)

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go worker(ctx, dbPool, enricher, domainChan, &wg, stats, skipDays, dnsResolver, *dnsTimeout, dnsQuerySlots)
	}

	// Setup signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	// Use a context to coordinate shutdown of the send goroutine
	sendCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Track if we've been interrupted
	var interrupted bool
	var interruptMutex sync.Mutex

	// Send domains to workers in a goroutine so we can handle interrupts
	start := time.Now()
	sendDone := make(chan bool, 1)
	go func() {
		defer func() {
			// Only the send goroutine closes the channel
			close(domainChan)
			sendDone <- true
		}()

		slog.Info("Sending domains to workers")
	sendLoop:
		for i, domain := range domains {
			// Check if interrupted before sending
			select {
			case <-sendCtx.Done():
				interruptMutex.Lock()
				interrupted = true
				interruptMutex.Unlock()
				slog.Info("Interrupted while queuing domains")
				break sendLoop
			default:
			}

			// Block until domain can be sent (don't skip domains)
			select {
			case domainChan <- domain:
				if (i+1)%10000 == 0 {
					percentage := float64(i+1) / float64(totalDomains) * 100
					slog.Info("Queued domains", "count", i+1, "total", totalDomains, "percentage", fmt.Sprintf("%.2f%%", percentage))
				}
			case <-sendCtx.Done():
				interruptMutex.Lock()
				interrupted = true
				interruptMutex.Unlock()
				slog.Info("Interrupted while queuing domains")
				break sendLoop
			}
		}
		if !interrupted {
			slog.Info("All domains queued, waiting for workers to complete")
		}
	}()

	// Wait for either domain sending to complete or interrupt signal
	select {
	case <-sendDone:
		// All domains queued, wait for workers to complete
		wg.Wait()
	case sig := <-sigChan:
		interruptMutex.Lock()
		interrupted = true
		interruptMutex.Unlock()

		slog.Info("Received interrupt signal, shutting down gracefully...", "signal", sig)
		// Cancel context to signal send goroutine to stop
		cancel()
		// Wait for send goroutine to close channel
		<-sendDone
		slog.Info("Waiting for workers to finish current domain processing...")
		wg.Wait()
		slog.Info("Graceful shutdown complete - all processed domains saved")

		// Show final stats
		duration := time.Since(start)
		success, errors, skipped, unresolved, ips := stats.getStats()
		totalProcessed := success + errors + skipped + unresolved
		var successRate float64
		var domainsPerSec float64
		var completionPercentage float64
		if success+errors > 0 {
			successRate = float64(success) / float64(success+errors) * 100
		}
		if duration.Seconds() > 0 {
			domainsPerSec = float64(totalProcessed) / duration.Seconds()
		}
		if totalDomains > 0 {
			completionPercentage = float64(totalProcessed) / float64(totalDomains) * 100
		}
		slog.Info("Resolver interrupted - final stats",
			"duration", duration,
			"domains_total", totalDomains,
			"domains_processed", totalProcessed,
			"completion", fmt.Sprintf("%.2f%%", completionPercentage),
			"domains_skipped", skipped,
			"domains_success", success,
			"domains_unresolved", unresolved,
			"domains_errors", errors,
			"ips_found", ips,
			"domains_per_sec", fmt.Sprintf("%.2f", domainsPerSec),
			"success_rate", fmt.Sprintf("%.1f%%", successRate))
		return
	}

	duration := time.Since(start)
	success, errors, skipped, unresolved, ips := stats.getStats()
	totalProcessed := success + errors + skipped + unresolved
	var successRate float64
	var domainsPerSec float64
	var completionPercentage float64
	if success+errors > 0 {
		successRate = float64(success) / float64(success+errors) * 100
	}
	if duration.Seconds() > 0 {
		domainsPerSec = float64(totalProcessed) / duration.Seconds()
	}
	if totalDomains > 0 {
		completionPercentage = float64(totalProcessed) / float64(totalDomains) * 100
	}
	slog.Info("Resolver completed",
		"duration", duration,
		"domains_total", totalDomains,
		"domains_processed", totalProcessed,
		"completion", fmt.Sprintf("%.2f%%", completionPercentage),
		"domains_skipped", skipped,
		"domains_success", success,
		"domains_unresolved", unresolved,
		"domains_errors", errors,
		"ips_found", ips,
		"domains_per_sec", fmt.Sprintf("%.2f", domainsPerSec),
		"success_rate", fmt.Sprintf("%.1f%%", successRate))
}

func readDomains(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var domains []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		domainName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(scanner.Text()), "."))
		if domainName != "" {
			domains = append(domains, domainName)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return domains, nil
}

// canonicalDomain returns the parser's normalized full domain. The database
// stores the registrable base domain in base_domains and the complete input in
// subdomains.full_domain_name.
func canonicalDomain(domainName string) (*domain.ParsedDomain, error) {
	parsed := domain.ParseDomain(domainName)
	if parsed == nil {
		return nil, fmt.Errorf("invalid domain name: %s", domainName)
	}
	parsed.FullDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parsed.FullDomain), "."))
	parsed.BaseDomain = strings.ToLower(strings.TrimSuffix(parsed.BaseDomain, "."))
	parsed.Subdomain = strings.ToLower(parsed.Subdomain)
	parsed.TLD = strings.ToLower(parsed.TLD)
	return parsed, nil
}

// filterNewDomains filters out domains that already have DNS records for all
// of the specified record types. Domains missing any requested type remain.
// filterRecentlyProcessed removes domains whose subdomain row was last seen within
// skipDays. It returns the remaining domains and the number that were filtered out.
// The lookup is chunked so the text[] parameter stays a reasonable size on large
// input files.
func filterRecentlyProcessed(ctx context.Context, dbPool *db.Pool, domains []string, skipDays int) ([]string, int, error) {
	if len(domains) == 0 || skipDays <= 0 {
		return domains, 0, nil
	}

	slog.Info("Checking for recently processed domains", "total", len(domains), "skip_recent_days", skipDays)

	const chunkSize = 20000
	recent := make(map[string]struct{})
	for start := 0; start < len(domains); start += chunkSize {
		end := start + chunkSize
		if end > len(domains) {
			end = len(domains)
		}
		rows, err := dbPool.Query(ctx, `
			SELECT full_domain_name
			FROM subdomains
			WHERE full_domain_name = ANY($1::text[])
			  AND last_resolution_at > NOW() - make_interval(days => $2)
		`, domains[start:end], skipDays)

		if err != nil {
			return nil, 0, fmt.Errorf("failed to query recently processed domains: %w", err)
		}

		for rows.Next() {
			var fullDomain string
			if err := rows.Scan(&fullDomain); err != nil {
				rows.Close()
				return nil, 0, fmt.Errorf("failed to scan recently processed domain: %w", err)
			}
			recent[fullDomain] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, 0, fmt.Errorf("failed to read recently processed domains: %w", err)
		}
		rows.Close()
	}

	remaining := make([]string, 0, len(domains)-len(recent))
	for _, domain := range domains {
		if _, ok := recent[domain]; ok {
			continue
		}
		remaining = append(remaining, domain)
	}

	skipped := len(domains) - len(remaining)
	slog.Info("Filtered domains (skip-recent-days)",
		"original", len(domains), "to_process", len(remaining), "skipped", skipped)

	return remaining, skipped, nil
}

func filterNewDomains(ctx context.Context, dbPool *db.Pool, domains []string, recordTypes []string) ([]string, error) {
	if len(domains) == 0 {
		return domains, nil
	}

	slog.Info("Checking for existing DNS records in database", "total", len(domains), "record_types", recordTypes)

	// Find domains that already have dns_records of the requested types
	rows, err := dbPool.Query(ctx, `
		SELECT s.full_domain_name, ARRAY_AGG(DISTINCT dr.record_type) AS record_types
		FROM subdomains s
		JOIN dns_records dr ON dr.subdomain_id = s.subdomain_id
		WHERE s.full_domain_name = ANY($1::text[])
		  AND dr.record_type = ANY($2::text[])
		  AND dr.inactive_at IS NULL
		GROUP BY s.full_domain_name
	`, domains, recordTypes)
	if err != nil {
		return nil, fmt.Errorf("failed to query existing DNS records: %w", err)
	}
	defer rows.Close()

	// Build a map of domain -> existing record types
	existing := make(map[string]map[string]struct{})
	count := 0
	for rows.Next() {
		var fullDomain string
		var types []string
		if err := rows.Scan(&fullDomain, &types); err != nil {
			continue
		}
		typeSet := make(map[string]struct{}, len(types))
		for _, t := range types {
			typeSet[strings.ToUpper(t)] = struct{}{}
		}
		existing[fullDomain] = typeSet
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to scan existing domains: %w", err)
	}

	slog.Info("Found domains with existing DNS records", "count", count)

	// Filter domains list
	var newDomains []string
	for _, domain := range domains {
		typeSet, ok := existing[domain]
		if !ok {
			newDomains = append(newDomains, domain)
			continue
		}

		// Keep domain if any requested type is missing
		hasAll := true
		for _, rt := range recordTypes {
			if _, present := typeSet[rt]; !present {
				hasAll = false
				break
			}
		}
		if !hasAll {
			newDomains = append(newDomains, domain)
		}
	}

	slog.Info("Filtered domains (only-new)", "original", len(domains), "new", len(newDomains), "existing", len(domains)-len(newDomains))

	return newDomains, nil
}

// parseRecordTypes parses a comma-separated list of record types.
func parseRecordTypes(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		p = strings.ToUpper(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func worker(ctx context.Context, dbPool *db.Pool, enricher *geoip.Enricher, domainChan <-chan string, wg *sync.WaitGroup, stats *statsCounter, skipDays int, dnsResolver *net.Resolver, dnsTimeout time.Duration, dnsQuerySlots chan struct{}) {
	defer wg.Done()

	for domain := range domainChan {
		ipsFound, err := processDomain(ctx, dbPool, enricher, domain, skipDays, dnsResolver, dnsTimeout, dnsQuerySlots)
		if err != nil {
			stats.incErrors()
			slog.Error("Failed to process domain", "domain", domain, "error", err)
		} else if ipsFound == -1 {
			// Domain was skipped (recently processed)
			stats.incSkipped()
		} else if ipsFound == 0 {
			// Domain was unresolved (saved to DB but no IPs)
			stats.incUnresolved()
		} else {
			// Domain resolved successfully with IPs
			stats.incSuccess()
			stats.addIPs(ipsFound)
			slog.Debug("Processed domain", "domain", domain, "ips", ipsFound)
		}
	}
}

type statsCounter struct {
	mu         sync.Mutex
	success    int64
	errors     int64
	skipped    int64
	unresolved int64
	totalIPs   int64
	total      int64 // Total domains to process
	lastLog    time.Time
}

func (s *statsCounter) incSuccess() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.success++
	s.maybeLog()
}

func (s *statsCounter) incErrors() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errors++
	s.maybeLog()
}

func (s *statsCounter) addIPs(count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalIPs += int64(count)
}

func (s *statsCounter) incSkipped() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.skipped++
	s.maybeLog()
}

func (s *statsCounter) incUnresolved() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unresolved++
	s.maybeLog()
}

func (s *statsCounter) maybeLog() {
	now := time.Now()
	if s.lastLog.IsZero() || now.Sub(s.lastLog) > 5*time.Second {
		s.lastLog = now
		var successRate float64
		if s.success+s.errors > 0 {
			successRate = float64(s.success) / float64(s.success+s.errors) * 100
		}
		totalProcessed := s.success + s.errors + s.skipped + s.unresolved
		var percentage float64
		if s.total > 0 {
			percentage = float64(totalProcessed) / float64(s.total) * 100
		}
		slog.Info("Progress update",
			"processed", totalProcessed,
			"total", s.total,
			"percentage", fmt.Sprintf("%.2f%%", percentage),
			"skipped", s.skipped,
			"success", s.success,
			"unresolved", s.unresolved,
			"errors", s.errors,
			"ips_found", s.totalIPs,
			"success_rate", fmt.Sprintf("%.1f%%", successRate))
	}
}

func (s *statsCounter) getStats() (success, errors, skipped, unresolved, ips int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.success, s.errors, s.skipped, s.unresolved, s.totalIPs
}

const maxConcurrentDNSQueries = 400

func withDNSQuerySlot(ctx context.Context, slots chan struct{}, timeout time.Duration, run func(context.Context) error) error {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return run(lookupCtx)
}

func processDomain(ctx context.Context, dbPool *db.Pool, enricher *geoip.Enricher, domainName string, skipDays int, dnsResolver *net.Resolver, dnsTimeout time.Duration, dnsQuerySlots chan struct{}) (int, error) {
	// OPTIMIZATION 1: Check skipDays before starting transaction (if we have a way to check)
	// For now, we'll do DNS resolution first to avoid holding transaction open

	var (
		addrs      []netip.Addr
		aErr       error
		mxRecords  []*net.MX
		mxErr      error
		nsRecords  []*net.NS
		nsErr      error
		txtRecords []string
		txtErr     error
		cname      string
		cnameErr   error
	)
	var lookupWG sync.WaitGroup
	lookup := func(run func(context.Context) error) func() {
		lookupWG.Add(1)
		return func() {
			defer lookupWG.Done()
			_ = withDNSQuerySlot(ctx, dnsQuerySlots, dnsTimeout, run)
		}
	}
	go lookup(func(lookupCtx context.Context) error {
		addrs, aErr = dnsResolver.LookupNetIP(lookupCtx, "ip", domainName)
		return aErr
	})()
	go lookup(func(lookupCtx context.Context) error {
		mxRecords, mxErr = dnsResolver.LookupMX(lookupCtx, domainName)
		return mxErr
	})()
	go lookup(func(lookupCtx context.Context) error {
		nsRecords, nsErr = dnsResolver.LookupNS(lookupCtx, domainName)
		return nsErr
	})()
	go lookup(func(lookupCtx context.Context) error {
		txtRecords, txtErr = dnsResolver.LookupTXT(lookupCtx, domainName)
		return txtErr
	})()
	go lookup(func(lookupCtx context.Context) error {
		cname, cnameErr = dnsResolver.LookupCNAME(lookupCtx, domainName)
		return cnameErr
	})()
	lookupWG.Wait()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	reconciled := make(map[string]bool, 5)
	if dnsLookupCompleted(aErr) {
		reconciled["A"] = true
		reconciled["AAAA"] = true
	} else {
		addrs = nil
		slog.Debug("Failed to resolve domain addresses", "domain", domainName, "error", aErr)
	}
	aResolved := aErr == nil && len(addrs) > 0

	mxEntries := make([]mxEntry, 0)
	nsEntries := make([]nsEntry, 0)
	txtValues := make([]string, 0)
	cnameValue := ""

	populateHostEntries := func(entriesByHost map[string]*mxEntry) []mxEntry {
		results := make([]mxEntry, 0, len(entriesByHost))
		for _, entry := range entriesByHost {
			results = append(results, *entry)
		}
		return results
	}

	if mxErr != nil {
		if dnsLookupCompleted(mxErr) {
			reconciled["MX"] = true
		}
		slog.Debug("No MX records found or failed to lookup MX", "domain", domainName, "error", mxErr)
	} else {
		reconciled["MX"] = true
		entriesByHost := make(map[string]*mxEntry)
		seenHostIPs := make(map[string]map[string]struct{})

		for _, mx := range mxRecords {
			mxHost := strings.TrimSuffix(mx.Host, ".")
			if mxHost == "" {
				continue
			}

			entry, exists := entriesByHost[mxHost]
			if !exists {
				entry = &mxEntry{
					Host:     mxHost,
					Priority: int(mx.Pref),
					IPs:      make([]netip.Addr, 0),
				}
				entriesByHost[mxHost] = entry
			} else if int(mx.Pref) < entry.Priority {
				entry.Priority = int(mx.Pref)
			}

			mxCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
			mxHostAddrs, err := dnsResolver.LookupNetIP(mxCtx, "ip", mxHost)
			cancel()
			if err != nil {
				slog.Debug("Failed to resolve MX host", "domain", domainName, "mx_host", mxHost, "error", err)
			} else {
				if _, ok := seenHostIPs[mxHost]; !ok {
					seenHostIPs[mxHost] = make(map[string]struct{})
				}

				for _, addr := range mxHostAddrs {
					addrStr := addr.String()
					if _, seen := seenHostIPs[mxHost][addrStr]; seen {
						continue
					}
					seenHostIPs[mxHost][addrStr] = struct{}{}
					entry.IPs = append(entry.IPs, addr)
				}
			}
		}

		mxEntries = populateHostEntries(entriesByHost)
		if len(mxEntries) > 0 {
			slog.Info("Resolved MX records", "domain", domainName, "records", len(mxEntries))
		}
	}

	if nsErr != nil {
		if dnsLookupCompleted(nsErr) {
			reconciled["NS"] = true
		}
		slog.Debug("No NS records found or failed to lookup NS", "domain", domainName, "error", nsErr)
	} else {
		reconciled["NS"] = true
		entriesByHost := make(map[string]*nsEntry)
		seenHostIPs := make(map[string]map[string]struct{})

		for _, ns := range nsRecords {
			nsHost := strings.TrimSuffix(ns.Host, ".")
			if nsHost == "" {
				continue
			}
			entry, exists := entriesByHost[nsHost]
			if !exists {
				entry = &nsEntry{Host: nsHost, IPs: make([]netip.Addr, 0)}
				entriesByHost[nsHost] = entry
			}

			nsCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
			nsHostAddrs, err := dnsResolver.LookupNetIP(nsCtx, "ip", nsHost)
			cancel()
			if err != nil {
				slog.Debug("Failed to resolve NS host", "domain", domainName, "ns_host", nsHost, "error", err)
				continue
			}
			seen := seenHostIPs[nsHost]
			if seen == nil {
				seen = make(map[string]struct{})
				seenHostIPs[nsHost] = seen
			}
			for _, addr := range nsHostAddrs {
				addrStr := addr.String()
				if _, ok := seen[addrStr]; ok {
					continue
				}
				seen[addrStr] = struct{}{}
				entry.IPs = append(entry.IPs, addr)
			}
		}

		for _, entry := range entriesByHost {
			nsEntries = append(nsEntries, *entry)
		}
		if len(nsEntries) > 0 {
			slog.Info("Resolved NS records", "domain", domainName, "records", len(nsEntries))
		}
	}

	if txtErr != nil {
		if dnsLookupCompleted(txtErr) {
			reconciled["TXT"] = true
		}
		slog.Debug("No TXT records found or failed to lookup TXT", "domain", domainName, "error", txtErr)
	} else {
		reconciled["TXT"] = true
		for _, txt := range txtRecords {
			if strings.TrimSpace(txt) != "" {
				txtValues = append(txtValues, txt)
			}
		}
		if len(txtValues) > 0 {
			slog.Info("Resolved TXT records", "domain", domainName, "records", len(txtValues))
		}
	}

	// Only record a CNAME when it differs from the queried name; LookupNetIP
	// already follows the CNAME chain to its A/AAAA addresses.
	if cnameErr != nil {
		if dnsLookupCompleted(cnameErr) {
			reconciled["CNAME"] = true
		}
		slog.Debug("No CNAME record found or failed to lookup CNAME", "domain", domainName, "error", cnameErr)
	} else {
		reconciled["CNAME"] = true
		canonical := strings.ToLower(strings.TrimSuffix(cname, "."))
		if canonical != "" && canonical != strings.ToLower(domainName) {
			cnameValue = canonical
			slog.Info("Resolved CNAME record", "domain", domainName, "target", cnameValue)
		}
	}

	const maxRetries = 3
	var lastErr error
	reconciledTypes := make([]string, 0, len(reconciled))
	for recordType := range reconciled {
		reconciledTypes = append(reconciledTypes, recordType)
	}
	sort.Strings(reconciledTypes)
	if len(reconciledTypes) == 0 {
		return saveUnresolvedDomain(ctx, dbPool, domainName, skipDays)
	}

	for retry := 0; retry < maxRetries; retry++ {
		if retry > 0 {
			backoff := time.Duration(retry) * 50 * time.Millisecond
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, ctx.Err()
			case <-timer.C:
			}
			slog.Debug("Retrying domain", "domain", domainName, "attempt", retry+1)
		}

		ipsFound, err := processDomainWithRetry(ctx, dbPool, enricher, domainName, skipDays, addrs, mxEntries, nsEntries, txtValues, cnameValue, reconciledTypes, aResolved)
		if err == nil {
			return ipsFound, nil
		}

		// Check if it's a deadlock error
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			if pgErr.Code == "40P01" { // Deadlock detected
				lastErr = err
				slog.Debug("Deadlock detected, retrying", "domain", domainName, "retry", retry+1)
				continue
			}
		}
		// Not a deadlock, return immediately
		return 0, err
	}

	return 0, fmt.Errorf("failed after %d retries: %w", maxRetries, lastErr)
}

// dnsLookupCompleted distinguishes an authoritative answer (including
// NXDOMAIN/NODATA) from a timeout, cancellation, or temporary resolver error.
func dnsLookupCompleted(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
}

// saveUnresolvedDomain saves a domain that failed to resolve to the database
// Returns 0 IPs to indicate the domain is unresolved
func saveUnresolvedDomain(ctx context.Context, dbPool *db.Pool, domainName string, skipDays int) (int, error) {
	// Start transaction
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	parsed, err := canonicalDomain(domainName)
	if err != nil {
		return 0, err
	}

	// Record every attempt, but do not touch last_seen: it is discovery state,
	// whereas last_resolution_at is the resolver's attempt timestamp.
	var subdomainID int64
	var hasDNSRecords bool
	err = tx.QueryRow(ctx, `
		WITH base_domain AS (
			INSERT INTO base_domains (domain_name, tld, last_seen)
			VALUES ($1, $2, NOW())
			ON CONFLICT (domain_name) DO UPDATE SET last_seen = NOW()
			RETURNING base_domain_id
		), subdomain_insert AS (
			INSERT INTO subdomains (base_domain_id, subdomain_name, full_domain_name, last_resolution_at, last_resolution_success)
			SELECT base_domain_id, $3, $4, NOW(), FALSE FROM base_domain
			ON CONFLICT (full_domain_name) DO UPDATE SET
				last_resolution_at = NOW(), last_resolution_success = FALSE
			RETURNING subdomain_id
		)
		SELECT si.subdomain_id,
			EXISTS (SELECT 1 FROM dns_records dr WHERE dr.subdomain_id = si.subdomain_id AND dr.inactive_at IS NULL)
		FROM subdomain_insert si`,
		parsed.BaseDomain, parsed.TLD, parsed.Subdomain, parsed.FullDomain).Scan(&subdomainID, &hasDNSRecords)
	if err != nil {
		return 0, fmt.Errorf("failed to insert base domain and subdomain: %w", err)
	}

	// A failed attempt must not erase a previously successful snapshot. The
	// legacy resolved flag remains true while active records are available.
	_, err = tx.Exec(ctx, `UPDATE subdomains SET resolved = $2 WHERE subdomain_id = $1`, subdomainID, hasDNSRecords)
	if err != nil {
		return 0, fmt.Errorf("failed to update resolved flag: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("failed to commit: %w", err)
	}
	return 0, nil

}

func processDomainWithRetry(ctx context.Context, dbPool *db.Pool, enricher *geoip.Enricher, domainName string, skipDays int, addrs []netip.Addr, mxEntries []mxEntry, nsEntries []nsEntry, txtValues []string, cnameValue string, reconciledTypes []string, addressResolved bool) (int, error) {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)
	parsed, err := canonicalDomain(domainName)
	if err != nil {
		return 0, err
	}

	var subdomainID int64
	err = tx.QueryRow(ctx, `
		WITH base_domain AS (
			INSERT INTO base_domains (domain_name, tld, last_seen)
			VALUES ($1, $2, NOW())
			ON CONFLICT (domain_name) DO UPDATE SET last_seen = NOW()
			RETURNING base_domain_id
		), subdomain_insert AS (
			INSERT INTO subdomains (base_domain_id, subdomain_name, full_domain_name, last_resolution_at, last_resolution_success, resolved)
			SELECT base_domain_id, $3, $4, NOW(), $5, $5 FROM base_domain
			ON CONFLICT (full_domain_name) DO UPDATE SET
				last_resolution_at = NOW(), last_resolution_success = EXCLUDED.last_resolution_success
			RETURNING subdomain_id
		)
		SELECT subdomain_id FROM subdomain_insert`,
		parsed.BaseDomain, parsed.TLD, parsed.Subdomain, parsed.FullDomain, addressResolved).Scan(&subdomainID)
	if err != nil {
		return 0, fmt.Errorf("failed to insert base domain and subdomain: %w", err)
	}

	ipCount := 0
	hostsCreated := 0
	hostsUpdated := 0
	recordTypeCounts := make(map[string]int)

	// Prepare DNS record batch for collection
	type dnsRecord struct {
		hostID     *int64
		recordType string
		target     string
		priority   *int
		txtValue   *string
	}
	var dnsRecords []dnsRecord

	// DEADLOCK PREVENTION (asns): ordering work by IP says nothing about the order in
	// which transactions touch asns rows - the IP -> ASN mapping is many-to-one, and a
	// single transaction reaches several ASNs across its A, MX and NS passes. Two
	// transactions holding disjoint IP locks could therefore take asns row locks in
	// opposite orders and deadlock (SQLSTATE 40P01).
	//
	// Enrichment is a pure mmap lookup with no DB involvement, so every address the
	// transaction will touch can be enriched first. That lets us upsert the full distinct
	// ASN set once, in ascending ASN order, before any host row is written - a global
	// ordering every transaction agrees on. It also removes duplicate Enrich calls and
	// duplicate asns upserts when the same IP appears as both an A and an MX/NS target.
	geoCache := make(map[netip.Addr]*geoip.GeoData)
	enrich := func(addr netip.Addr) *geoip.GeoData {
		if cached, ok := geoCache[addr]; ok {
			return cached
		}
		geoData, err := enricher.Enrich(net.IP(addr.AsSlice()))
		if err != nil {
			slog.Debug("Failed to enrich IP", "ip", addr.String(), "error", err)
			geoData = &geoip.GeoData{}
		}
		geoCache[addr] = geoData
		return geoData
	}

	allAddrs := make([]netip.Addr, 0, len(addrs))
	allAddrs = append(allAddrs, addrs...)
	for _, entry := range mxEntries {
		allAddrs = append(allAddrs, entry.IPs...)
	}
	for _, entry := range nsEntries {
		allAddrs = append(allAddrs, entry.IPs...)
	}

	// DEADLOCK PREVENTION (hosts): same transaction-wide ordering problem. Sorting inside
	// processAddrLocks only orders the addresses of a single pass, but a transaction makes
	// three passes (A, then each MX, then each NS). Globally the acquisition order is
	// therefore unsorted: a transaction with A={5} MX={3} locks 5 then 3, while one with
	// A={3} MX={5} locks 3 then 5 - a deadlock. Take every advisory lock the transaction
	// needs here, once, in ascending lock-ID order.
	lockIDs := make([]int64, 0, len(allAddrs))
	seenLockIDs := make(map[int64]struct{}, len(allAddrs))
	for _, addr := range allAddrs {
		lockID := ipToLockID(addr.String())
		if _, ok := seenLockIDs[lockID]; ok {
			continue
		}
		seenLockIDs[lockID] = struct{}{}
		lockIDs = append(lockIDs, lockID)
	}
	sort.Slice(lockIDs, func(i, j int) bool { return lockIDs[i] < lockIDs[j] })

	for _, lockID := range lockIDs {
		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockID); err != nil {
			return 0, fmt.Errorf("failed to acquire lock: %w", err)
		}
	}

	type asnInfo struct {
		organization string
		domain       string
	}
	asnInfos := make(map[int64]asnInfo)
	for _, addr := range allAddrs {
		geoData := enrich(addr)
		if geoData.ASN == 0 {
			continue
		}
		asn := int64(geoData.ASN)
		// Prefer the first non-empty value seen for this ASN.
		existing := asnInfos[asn]
		if existing.organization == "" {
			existing.organization = geoData.Organization
		}
		if existing.domain == "" {
			existing.domain = geoData.ASDomain
		}
		asnInfos[asn] = existing
	}

	if len(asnInfos) > 0 {
		sortedASNs := make([]int64, 0, len(asnInfos))
		for asn := range asnInfos {
			sortedASNs = append(sortedASNs, asn)
		}
		sort.Slice(sortedASNs, func(i, j int) bool { return sortedASNs[i] < sortedASNs[j] })

		orgs := make([]*string, 0, len(sortedASNs))
		domains := make([]*string, 0, len(sortedASNs))
		for _, asn := range sortedASNs {
			info := asnInfos[asn]
			orgs = append(orgs, nullableString(info.organization))
			domains = append(domains, nullableString(info.domain))
		}

		// ORDER BY asn fixes the order rows are locked in, so concurrent transactions
		// touching an overlapping ASN set always contend in the same direction.
		if _, err = tx.Exec(ctx,
			`INSERT INTO asns (asn, organization, as_domain, last_seen)
			 SELECT u.asn, u.organization, u.as_domain, NOW()
			 FROM unnest($1::bigint[], $2::text[], $3::text[]) AS u(asn, organization, as_domain)
			 ORDER BY u.asn
			 ON CONFLICT (asn) DO UPDATE SET
				organization = COALESCE(EXCLUDED.organization, asns.organization),
				as_domain = COALESCE(EXCLUDED.as_domain, asns.as_domain),
				last_seen = NOW()`,
			sortedASNs, orgs, domains,
		); err != nil {
			return 0, fmt.Errorf("failed to upsert asns: %w", err)
		}
	}

	processAddrLocks := func(addresses []netip.Addr, recordType string, target string, recordPriority *int, countAddress bool) error {
		if len(addresses) == 0 {
			return nil
		}

		for _, addr := range addresses {
			if countAddress {
				ipCount++
			}

			// Advisory locks, enrichment and the asns upsert all already happened above,
			// before any host row was written - see the deadlock-prevention notes there.
			geoData := enrich(addr)

			// Insert or update host (now serialized by advisory lock)
			var hostID int64
			var firstSeen time.Time
			var isNewHost bool
			err = tx.QueryRow(ctx,
				`INSERT INTO hosts (ip_address, country_code, city, continent_code, asn, last_seen)
				 VALUES ($1, $2, $3, $4, $5, NOW())
				 ON CONFLICT (ip_address) DO UPDATE SET
					last_seen = NOW(),
					country_code = COALESCE(EXCLUDED.country_code, hosts.country_code),
					city = COALESCE(EXCLUDED.city, hosts.city),
					continent_code = COALESCE(EXCLUDED.continent_code, hosts.continent_code),
					asn = COALESCE(EXCLUDED.asn, hosts.asn)
				 RETURNING host_id, first_seen`,
				addr.String(), // Use netip.Addr.String() - more efficient
				nullString(geoData.CountryCode),
				nullString(geoData.City),
				nullString(geoData.ContinentCode),
				nullInt64(int64(geoData.ASN)),
			).Scan(&hostID, &firstSeen)
			if err != nil {
				return fmt.Errorf("failed to insert host: %w", err)
			}

			// Check if this is a new host (first_seen is very recent)
			if time.Since(firstSeen) < 1*time.Second {
				isNewHost = true
				hostsCreated++
			} else {
				hostsUpdated++
			}

			// Collect DNS record for batch insert
			hostIDCopy := hostID
			var priorityCopy *int
			if recordPriority != nil {
				p := *recordPriority
				priorityCopy = &p
			}

			record := dnsRecord{
				hostID:     &hostIDCopy,
				recordType: recordType,
				target:     target,
				priority:   priorityCopy,
			}

			dnsRecords = append(dnsRecords, record)
			recordTypeCounts[recordType]++

			if isNewHost {
				slog.Debug("Created new host", "ip", addr.String(), "record_type", recordType, "country", geoData.CountryCode, "asn", geoData.ASN)
			}
		}

		return nil
	}

	// Process primary A and AAAA records.
	for _, addr := range addrs {
		recordType := "AAAA"
		if addr.Is4() {
			recordType = "A"
		}
		if err := processAddrLocks([]netip.Addr{addr}, recordType, "", nil, true); err != nil {
			return 0, err
		}
	}

	// Process MX record IPs (if any)
	for _, entry := range mxEntries {
		priority := entry.Priority
		if err := processAddrLocks(entry.IPs, "MX", entry.Host, &priority, false); err != nil {
			return 0, err
		}

		if len(entry.IPs) == 0 {
			p := entry.Priority
			record := dnsRecord{
				recordType: "MX",
				target:     entry.Host,
				priority:   &p,
			}
			dnsRecords = append(dnsRecords, record)
			recordTypeCounts["MX"]++
			slog.Info("Stored MX record without IP", "domain", domainName, "host", entry.Host, "priority", entry.Priority)
		}
	}

	// Process NS record IPs (if any)
	for _, entry := range nsEntries {
		if err := processAddrLocks(entry.IPs, "NS", entry.Host, nil, false); err != nil {
			return 0, err
		}

		if len(entry.IPs) == 0 {
			record := dnsRecord{
				recordType: "NS",
				target:     entry.Host,
			}
			dnsRecords = append(dnsRecords, record)
			recordTypeCounts["NS"]++
			slog.Info("Stored NS record without IP", "domain", domainName, "host", entry.Host)
		}
	}

	// Store the CNAME target (no IP address of its own - the chain's final A records are
	// already stored above under the A record type).
	if cnameValue != "" {
		record := dnsRecord{
			recordType: "CNAME",
			target:     cnameValue,
		}
		dnsRecords = append(dnsRecords, record)
		recordTypeCounts["CNAME"]++
		slog.Info("Stored CNAME record", "domain", domainName, "target", cnameValue)
	}

	// Store TXT records (no IP address)
	for _, txt := range txtValues {
		txtCopy := txt
		record := dnsRecord{
			recordType: "TXT",
			txtValue:   &txtCopy,
		}
		dnsRecords = append(dnsRecords, record)
		recordTypeCounts["TXT"]++
		slog.Info("Stored TXT record", "domain", domainName, "value", txt)
	}

	// OPTIMIZATION: Batch DNS record inserts to reduce network round trips
	// Use a single INSERT with VALUES clause instead of multiple individual inserts
	if len(dnsRecords) > 0 {
		// Deduplicate DNS records by host, record type, target, priority, and TXT value to prevent conflicts
		uniqueRecords := make(map[string]bool)
		uniqueDNSRecords := make([]dnsRecord, 0, len(dnsRecords))
		for _, record := range dnsRecords {
			hostKey := "nil"
			if record.hostID != nil {
				hostKey = fmt.Sprintf("%d", *record.hostID)
			}
			priorityKey := "nil"
			if record.priority != nil {
				priorityKey = fmt.Sprintf("%d", *record.priority)
			}
			txtKey := "nil"
			if record.txtValue != nil {
				txtKey = *record.txtValue
			}
			key := fmt.Sprintf("%s|%s|%s|%s|%s", record.recordType, hostKey, record.target, priorityKey, txtKey)
			if !uniqueRecords[key] {
				uniqueRecords[key] = true
				uniqueDNSRecords = append(uniqueDNSRecords, record)
			}
		}

		// Build VALUES clause and arguments for batch insert
		values := make([]interface{}, 0, len(uniqueDNSRecords)*6)
		placeholders := make([]string, 0, len(uniqueDNSRecords))
		argNum := 1
		for _, record := range uniqueDNSRecords {
			placeholders = append(placeholders, fmt.Sprintf("($%d, $%d, $%d, NOW(), $%d, $%d, $%d)", argNum, argNum+1, argNum+2, argNum+3, argNum+4, argNum+5))
			values = append(values, subdomainID)
			if record.hostID != nil {
				values = append(values, *record.hostID)
			} else {
				values = append(values, nil)
			}
			values = append(values, record.recordType, record.target)
			if record.priority != nil {
				values = append(values, *record.priority)
			} else {
				values = append(values, nil)
			}
			if record.txtValue != nil {
				values = append(values, *record.txtValue)
			} else {
				values = append(values, nil)
			}
			argNum += 6
		}

		query := fmt.Sprintf(`INSERT INTO dns_records (subdomain_id, host_id, record_type, last_resolved, record_target, record_priority, txt_value)
		 VALUES %s
		 ON CONFLICT (subdomain_id, record_type, COALESCE(record_target, ''), COALESCE(host_id, -1), COALESCE(record_priority, -1), COALESCE(txt_value, '')) WHERE inactive_at IS NULL
		 DO UPDATE SET last_resolved = NOW(), inactive_at = NULL,
		              record_priority = EXCLUDED.record_priority,
		              txt_value = EXCLUDED.txt_value`,
			strings.Join(placeholders, ", "))

		if _, err = tx.Exec(ctx, query, values...); err != nil {
			return 0, fmt.Errorf("failed to batch insert DNS records: %w", err)
		}

		incomingRecordTypes := make([]string, 0, len(uniqueDNSRecords))
		incomingHostIDs := make([]int64, 0, len(uniqueDNSRecords))
		incomingTargets := make([]string, 0, len(uniqueDNSRecords))
		incomingPriorities := make([]int, 0, len(uniqueDNSRecords))
		incomingTXTValues := make([]string, 0, len(uniqueDNSRecords))
		for _, record := range uniqueDNSRecords {
			incomingRecordTypes = append(incomingRecordTypes, record.recordType)
			if record.hostID != nil {
				incomingHostIDs = append(incomingHostIDs, *record.hostID)
			} else {
				incomingHostIDs = append(incomingHostIDs, -1)
			}
			incomingTargets = append(incomingTargets, record.target)
			if record.priority != nil {
				incomingPriorities = append(incomingPriorities, *record.priority)
			} else {
				incomingPriorities = append(incomingPriorities, -1)
			}
			if record.txtValue != nil {
				incomingTXTValues = append(incomingTXTValues, *record.txtValue)
			} else {
				incomingTXTValues = append(incomingTXTValues, "")
			}
		}

		if _, err = tx.Exec(ctx, `
            UPDATE dns_records dr
            SET inactive_at = NOW()
            WHERE dr.subdomain_id = $1
	              AND dr.inactive_at IS NULL
	              AND dr.record_type = ANY($7::text[])
              AND NOT EXISTS (
                SELECT 1
                FROM unnest($2::text[], $3::bigint[], $4::text[], $5::integer[], $6::text[]) AS incoming(record_type, host_id, record_target, record_priority, txt_value)
                WHERE incoming.record_type = dr.record_type
                  AND COALESCE(incoming.record_target, '') = COALESCE(dr.record_target, '')
                  AND COALESCE(incoming.host_id, -1) = COALESCE(dr.host_id, -1)
                  AND COALESCE(incoming.record_priority, -1) = COALESCE(dr.record_priority, -1)
                  AND COALESCE(incoming.txt_value, '') = COALESCE(dr.txt_value, '')
			  )`, subdomainID, incomingRecordTypes, incomingHostIDs, incomingTargets, incomingPriorities, incomingTXTValues, reconciledTypes); err != nil {
			return 0, fmt.Errorf("failed to expire DNS records: %w", err)
		}
	}

	// Reconcile successfully queried types even when their authoritative result
	// set is empty. Types whose lookup failed are intentionally left untouched.
	if len(dnsRecords) == 0 {
		if _, err = tx.Exec(ctx, `UPDATE dns_records SET inactive_at = NOW()
			WHERE subdomain_id = $1 AND inactive_at IS NULL AND record_type = ANY($2::text[])`,
			subdomainID, reconciledTypes); err != nil {
			return 0, fmt.Errorf("failed to expire empty DNS snapshot: %w", err)
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE subdomains SET resolved = EXISTS
		(SELECT 1 FROM dns_records WHERE subdomain_id = $1 AND inactive_at IS NULL)
		WHERE subdomain_id = $1`, subdomainID); err != nil {
		return 0, fmt.Errorf("failed to update resolution state: %w", err)
	}

	// Commit transaction
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}

	if ipCount > 0 || len(recordTypeCounts) > 0 {
		slog.Info("Domain processed",
			"domain", domainName,
			"ips", ipCount,
			"hosts_created", hostsCreated,
			"hosts_updated", hostsUpdated,
			"records", recordTypeCounts)
	}

	return ipCount, nil
}

// createDNSResolver creates a DNS resolver with optional custom DNS server
func createDNSResolver(dnsServer string) *net.Resolver {
	resolver := &net.Resolver{
		PreferGo: true, // Use Go's DNS resolver instead of system resolver
	}

	// If custom DNS server is specified, use it
	if dnsServer != "" {
		// Ensure port is specified
		if _, _, err := net.SplitHostPort(dnsServer); err != nil {
			// No port specified, add default port 53
			dnsServer = net.JoinHostPort(dnsServer, "53")
		}

		resolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 3 * time.Second, // Connection timeout
			}
			return d.DialContext(ctx, network, dnsServer)
		}
		slog.Info("Using custom DNS server", "server", dnsServer)
	} else {
		slog.Info("Using system DNS resolver")
	}

	return resolver
}

// ipToLockID converts an IP address string to a 64-bit integer for advisory lock
func ipToLockID(ipStr string) int64 {
	hash := md5.Sum([]byte(ipStr))
	// Use first 8 bytes to create a 64-bit integer
	return int64(binary.BigEndian.Uint64(hash[:8]))
}

func nullString(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// nullableString is the typed counterpart of nullString, for array parameters where
// pgx needs a concrete []*string rather than a slice of interface{}.
func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nullInt64(n int64) interface{} {
	if n == 0 {
		return nil
	}
	return n
}
