package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"log/slog"

	"github.com/cakrawala/internal/db"
	"github.com/cakrawala/internal/domain"
)

// Global counter for logging raw responses (only first 5)
var rawResponseLogCount int64

// Global counter for logging HTTP body extractions (only first 10)
var httpBodyLogCount int64

// Global toggle for security.txt checks (set from flag)
var enableSecurityTxtChecks bool

// Global toggle to upsert base_domains/subdomains when --host is a domain
var enableUpsertDomainOnHost bool

// Global toggle to resolve DNS (A) and upsert dns_records when --host is a domain
var enableResolveDNSOnHost bool

func main() {
	var (
		protocol           = flag.String("protocol", "all", "Protocol to grab (all, http, tls, ssh, smtp, ftp, imap, pop3, mongodb, mysql, postgres, redis, telnet, bacnet, fox, modbus, ntp, oracle, smb)")
		port               = flag.Int("port", 0, "Port to target (0 = use default for protocol, only used when protocol is not 'all')")
		days               = flag.Int("days", 3, "Number of days to look back for services")
		workers            = flag.Int("workers", 200, "Number of worker goroutines for ingesting results")
		rescan             = flag.Bool("rescan", false, "Rescan services that already have banners (default: only scan services without banners)")
		host               = flag.String("host", "", "Filter by specific host/IP address or domain name (e.g., 192.168.1.1 or example.com)")
		tld                = flag.String("tld", "", "Filter by Top-Level Domain (e.g., com, id, go.id, co.id)")
		checkSecurityTxt   = flag.Bool("check-security-txt", false, "Attempt to fetch /.well-known/security.txt (and /security.txt fallback) for HTTP/HTTPS targets and record result in metadata")
		upsertDomainOnHost = flag.Bool("upsert-domain-on-host", false, "When --host is a domain, upsert base_domains and subdomains before scanning")
		resolveDNSOnHost   = flag.Bool("resolve-dns-on-host", false, "When --host is a domain, resolve A records and upsert dns_records; sets subdomain.resolved=TRUE")
	)
	flag.Parse()
	enableSecurityTxtChecks = *checkSecurityTxt
	enableUpsertDomainOnHost = *upsertDomainOnHost
	enableResolveDNSOnHost = *resolveDNSOnHost

	// Setup logging
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)
	if *workers <= 0 {
		slog.Error("workers must be greater than zero")
		os.Exit(2)
	}
	if *days < 0 {
		slog.Error("days must not be negative")
		os.Exit(2)
	}
	if *port < 0 || *port > 65535 {
		slog.Error("port must be between 0 and 65535")
		os.Exit(2)
	}

	// Setup graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hadFailures := false
	defer func() {
		if hadFailures {
			os.Exit(1)
		}
	}()

	// Handle interrupt signals (Ctrl+C, SIGTERM)
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigChan
		slog.Info("Received shutdown signal", "signal", sig)
		slog.Info("Initiating graceful shutdown...")
		cancel()
	}()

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

	// Get list of protocols to scan
	protocolsToScan := getProtocolsToScan(*protocol, *port)

	if len(protocolsToScan) == 0 {
		slog.Error("Invalid protocol or no protocols to scan", "protocol", *protocol)
		os.Exit(1)
	}

	slog.Info("Starting grabber", "protocols", len(protocolsToScan), "days", *days, "workers", *workers, "rescan", *rescan)

	// Log protocol mappings and calculate total targets
	totalTargetsAcrossProtocols := 0
	for _, p := range protocolsToScan {
		slog.Info("Protocol mapping", "input", *protocol, "scan_protocol", p.Name, "port", p.Port, "note", "scan_protocol is used for zgrab2, but original protocol name will be saved to DB")

		// Get target count for this protocol to show total upfront
		useDomainForTLS := (p.Name == "tls" || p.Name == "https") && p.Port == 443
		serviceMap, _, _, err := getTargets(ctx, dbPool, p.Port, p.Name, *days, *rescan, useDomainForTLS, *host, *tld)
		if err == nil {
			totalTargetsAcrossProtocols += len(serviceMap)
		}
	}

	// Log total targets summary at the start
	if totalTargetsAcrossProtocols > 0 {
		logFields := []interface{}{"total_targets_to_process", totalTargetsAcrossProtocols, "protocols", len(protocolsToScan), "workers", *workers, "days", *days, "rescan", *rescan}
		if *tld != "" {
			logFields = append(logFields, "tld", *tld)
		}
		if *host != "" {
			logFields = append(logFields, "host", *host)
		}
		slog.Info("=== GRABBER SUMMARY ===", logFields...)
	} else {
		logFields := []interface{}{"total_targets_to_process", 0, "protocols", len(protocolsToScan), "note", "No targets found matching criteria"}
		if *tld != "" {
			logFields = append(logFields, "tld", *tld)
		}
		if *host != "" {
			logFields = append(logFields, "host", *host)
		}
		slog.Info("=== GRABBER SUMMARY ===", logFields...)
	}

	// Scan each protocol
	for _, protocolInfo := range protocolsToScan {
		// Check if context was cancelled
		if ctx.Err() != nil {
			slog.Info("Shutdown requested, stopping protocol processing", "protocol", protocolInfo.Name)
			break
		}

		slog.Info("Processing protocol", "protocol", protocolInfo.Name, "port", protocolInfo.Port)
		if err := processProtocol(ctx, dbPool, protocolInfo.Name, protocolInfo.Port, *days, *workers, *rescan, *host, *tld); err != nil {
			if ctx.Err() != nil {
				slog.Info("Protocol processing interrupted by shutdown", "protocol", protocolInfo.Name)
				break
			}
			slog.Error("Failed to process protocol", "protocol", protocolInfo.Name, "error", err)
			hadFailures = true
			// Continue with next protocol instead of exiting
			continue
		}
	}

	if ctx.Err() != nil {
		slog.Info("Grabber shutdown complete")
	} else {
		slog.Info("Grabber completed successfully")
	}
}

type protocolInfo struct {
	Name string
	Port int
}

func getProtocolsToScan(protocol string, port int) []protocolInfo {
	protocolLower := strings.ToLower(protocol)

	// Keep "https" as "https" - we use HTTP module for HTTPS which captures HTTP response body
	// Don't convert to "tls" - TLS module only does handshakes, not HTTP requests

	// Support comma-separated protocols, e.g., "http,https"
	if strings.Contains(protocolLower, ",") {
		parts := strings.Split(protocolLower, ",")
		seen := make(map[string]struct{})
		protocols := make([]protocolInfo, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			defaultPort := getDefaultPort(p)
			if defaultPort == 0 {
				continue
			}
			// When multiple protocols are specified, use each protocol's default port
			protocols = append(protocols, protocolInfo{Name: p, Port: defaultPort})
		}
		return protocols
	}

	// If "all", return all supported protocols
	if protocolLower == "all" || protocolLower == "" {
		allProtocols := []string{
			"http", "tls", "ssh", "smtp", "ftp", "imap", "pop3",
			"mongodb", "mysql", "postgres", "redis", "telnet",
			"bacnet", "fox", "modbus", "ntp", "oracle", "smb",
		}

		protocols := make([]protocolInfo, 0, len(allProtocols))
		for _, p := range allProtocols {
			protocolPort := getDefaultPort(p)
			if protocolPort > 0 {
				protocols = append(protocols, protocolInfo{Name: p, Port: protocolPort})
			}
		}
		return protocols
	}

	// Single protocol mode
	targetPort := port
	if targetPort == 0 {
		targetPort = getDefaultPort(protocolLower)
	}

	if targetPort == 0 {
		return nil
	}

	return []protocolInfo{{Name: protocolLower, Port: targetPort}}
}

func processProtocol(ctx context.Context, dbPool *db.Pool, protocol string, port, days, workers int, rescan bool, host string, tldFilter string) error {
	// Claim one write-generation token before snapshotting targets. Every
	// service write from this protocol pass is conditional on no newer token,
	// so a delayed older grabber run can never overwrite a fresher
	// observation.
	runGeneration, err := dbPool.NextServiceWriteGeneration(ctx)
	if err != nil {
		return fmt.Errorf("failed to allocate service write generation: %w", err)
	}
	slog.Info("Allocated service write generation", "generation", runGeneration, "protocol", protocol, "port", port)

	// For TLS/HTTPS on port 443, use domain names instead of IPs for better certificate handling
	useDomainForTLS := (protocol == "tls" || protocol == "https") && port == 443

	var targets []targetInfo
	var serviceMap map[string]int64
	var hostIDMap map[string]int64
	var targetNameMap map[string]string

	// If host parameter is provided, use it directly instead of querying database
	if host != "" {
		slog.Info("Using host parameter directly", "host", host, "protocol", protocol, "port", port)

		// Determine if host is IP or domain
		var ipAddress string
		var targetName string

		if net.ParseIP(host) != nil {
			// It's an IP address
			ipAddress = host
			targetName = host
			slog.Info("Host is IP address", "ip", host)
		} else {
			// It's a domain name - always resolve to IP for connection
			// But keep domain name for SNI (TLS/HTTPS)
			targetName = host
			// Optionally upsert base_domain and subdomain records
			var upsertedSubdomainID int64
			if pd := domain.ParseDomain(targetName); pd != nil {
				if enableUpsertDomainOnHost {
					if bdID, sdID, err := upsertDomainAndSubdomain(ctx, dbPool, pd); err != nil {
						slog.Warn("Failed to upsert domain/subdomain", "domain", targetName, "error", err)
					} else {
						slog.Info("Upserted domain/subdomain for host", "domain", targetName, "base_domain_id", bdID, "subdomain_id", sdID)
						upsertedSubdomainID = sdID
					}
				}
			} else {
				slog.Warn("Cannot parse domain; skipping domain upsert/resolve", "domain", targetName)
			}
			addrs, err := net.LookupHost(host)
			if err != nil || len(addrs) == 0 {
				return fmt.Errorf("failed to resolve domain %s: %w", host, err)
			}
			ipAddress = addrs[0] // Use first resolved IP
			if useDomainForTLS {
				slog.Info("Resolved domain to IP (will use domain for SNI)", "domain", host, "ip", ipAddress)
			} else {
				slog.Info("Resolved domain to IP", "domain", host, "ip", ipAddress)
			}
			// Optionally upsert DNS A records and mark subdomain resolved
			if enableResolveDNSOnHost && upsertedSubdomainID != 0 {
				if err := upsertDNSARecords(ctx, dbPool, upsertedSubdomainID, addrs); err != nil {
					slog.Warn("Failed to upsert DNS A records for host", "domain", targetName, "error", err)
				} else {
					slog.Info("Upserted DNS A records for host", "domain", targetName, "subdomain_id", upsertedSubdomainID, "count", len(addrs))
				}
			}
		}

		// Get or create host_id and service_id in database
		hostID, serviceID, err := getOrCreateHostAndService(ctx, dbPool, ipAddress, port, runGeneration)
		if err != nil {
			return fmt.Errorf("failed to get/create host and service: %w", err)
		}

		// Create target info
		key := serviceKey(ipAddress, port)
		targets = []targetInfo{{
			ip:         ipAddress,
			port:       strconv.Itoa(port),
			serviceID:  serviceID,
			key:        key,
			targetName: targetName,
		}}

		// Create maps for compatibility with existing code
		serviceMap = map[string]int64{key: serviceID}
		hostIDMap = map[string]int64{key: hostID}
		targetNameMap = map[string]string{key: targetName}

		slog.Info("Target prepared", "host", host, "ip", ipAddress, "port", port, "host_id", hostID, "service_id", serviceID)
	} else {
		// Get targets from database (original behavior)
		slog.Info("Fetching targets from database", "protocol", protocol, "port", port, "rescan", rescan, "use_domain_for_tls", useDomainForTLS, "tld", tldFilter)
		var targetNameMap map[string]string
		var err error
		serviceMap, hostIDMap, targetNameMap, err = getTargets(ctx, dbPool, port, protocol, days, rescan, useDomainForTLS, "", tldFilter)
		if err != nil {
			return fmt.Errorf("failed to get targets: %w", err)
		}

		if len(serviceMap) == 0 {
			slog.Info("No targets found", "protocol", protocol, "port", port)
			return nil
		}

		slog.Info("Total targets to process", "protocol", protocol, "port", port, "total_count", len(serviceMap))

		// Process targets in batches to avoid creating too many subprocesses
		// Using library mode, we can process larger batches efficiently
		targets = make([]targetInfo, 0, len(serviceMap))
		for key, serviceID := range serviceMap {
			ipAddress, portText, splitErr := net.SplitHostPort(key)
			if splitErr != nil {
				slog.Warn("Invalid service target key", "key", key, "error", splitErr)
				continue
			}
			// Get target name (domain for TLS/HTTPS, IP for others)
			targetName := ipAddress // Default to IP
			if name, ok := targetNameMap[key]; ok && name != "" && name != ipAddress {
				targetName = name
				// Log first few to verify domain is being used
				if len(targets) < 5 {
					slog.Info("Using domain for target", "ip", ipAddress, "domain", targetName, "port", portText, "protocol", protocol)
				}
			} else {
				// Log if domain not found (first few only)
				if len(targets) < 5 {
					slog.Info("Using IP for target (domain not found)", "ip", ipAddress, "port", portText, "protocol", protocol, "key", key)
				}
			}
			targets = append(targets, targetInfo{
				ip:         ipAddress,
				port:       portText,
				serviceID:  serviceID,
				key:        key,
				targetName: targetName,
			})
		}
	}

	// Create channel for scan results
	resultChan := make(chan grabResult, workers*10)
	var wg sync.WaitGroup
	var ingestionFailed atomic.Bool

	// Start ingestion workers
	for range workers {
		wg.Add(1)
		go updateWorker(ctx, dbPool, resultChan, &wg, runGeneration, &ingestionFailed)
	}

	// Scan targets using zgrab2 (batch processing for efficiency)
	slog.Info("Starting zgrab2 scans", "protocol", protocol, "port", port, "total_targets", len(targets))

	scannedCount := 0
	batchFailures := 0
	const batchSize = 100
	totalBatches := (len(targets) + batchSize - 1) / batchSize
	slog.Info("Processing targets in batches", "total_targets", len(targets), "batch_size", batchSize, "total_batches", totalBatches)

	for i := 0; i < len(targets); i += batchSize {
		// Check if context was cancelled
		if ctx.Err() != nil {
			slog.Info("Shutdown requested, stopping batch processing", "processed_batches", i/batchSize, "total_batches", totalBatches)
			break
		}

		end := i + batchSize
		if end > len(targets) {
			end = len(targets)
		}
		batch := targets[i:end]

		slog.Info("Processing batch", "batch_num", i/batchSize+1, "total_batches", totalBatches, "batch_size", len(batch), "first_target", fmt.Sprintf("%s:%s", batch[0].ip, batch[0].port))

		// Use subprocess mode for PostgreSQL to avoid fatal errors from version parsing
		// The zgrab2 postgres module can call os.Exit() on version parsing errors, which kills the process
		var results []ZGrabResult
		var err error
		if protocol == "postgres" {
			results, err = runZGrab2Batch(ctx, protocol, batch)
		} else {
			// Process batch and send results using zgrab2 library
			results, err = runZGrab2BatchLib(ctx, protocol, batch)
		}
		if err != nil {
			if ctx.Err() != nil {
				slog.Info("Batch scan interrupted by shutdown", "batch_start", i)
				break
			}
			batchFailures++
			slog.Warn("ZGrab2 batch scan failed", "batch_start", i, "batch_size", len(batch), "partial_results", len(results), "error", err)
			if len(results) == 0 {
				continue
			}
		}
		slog.Info("ZGrab2 batch completed", "batch_start", i, "results_returned", len(results))
		if len(results) == 0 {
			slog.Warn("ZGrab2 batch produced no successful observations; preserving existing service projections", "batch_start", i, "batch_size", len(batch), "observation_status", "failed_or_empty")
		}
		if len(results) > 0 {
			slog.Info("ZGrab2 batch returned results", "batch_start", i, "results", len(results), "first_result_ip", results[0].IP)
		} else {
			slog.Warn("ZGrab2 batch returned no results", "batch_start", i, "batch_size", len(batch))
		}

		// Create a map of IP -> target for matching results to targets
		targetMap := make(map[string]targetInfo)
		for _, target := range batch {
			targetMap[target.ip] = target
		}

		// Process each result
		matchedCount := 0
		for _, result := range results {
			// Check if context was cancelled before processing each result
			if ctx.Err() != nil {
				slog.Info("Shutdown requested, stopping result processing", "processed_in_batch", matchedCount, "total_in_batch", len(results))
				break
			}

			// Match result to target by IP to get the correct port
			target, ok := targetMap[result.IP]
			if !ok {
				slog.Warn("Result IP not found in batch targets", "ip", result.IP, "batch_size", len(batch))
				continue
			}

			// Parse port from target (it's stored as string)
			portNum, err := strconv.Atoi(target.port)
			if err != nil {
				slog.Warn("Failed to parse port from target", "ip", result.IP, "port_str", target.port, "error", err)
				continue
			}

			// Use the port from the target to create the lookup key
			key := serviceKey(result.IP, portNum)
			serviceID, ok := serviceMap[key]
			hostID, hasHostID := hostIDMap[key]
			if !ok || !hasHostID {
				// Sample first 5 keys from serviceMap for debugging
				keys := make([]string, 0, 5)
				for k := range serviceMap {
					if len(keys) >= 5 {
						break
					}
					keys = append(keys, k)
				}
				slog.Warn("Service not found in map", "key", key, "ip", result.IP, "port", portNum, "available_keys_sample", keys)
				continue
			}

			// Update result.Port for downstream processing
			result.Port = portNum

			// Extract banner data
			bannerData := extractBannerData(&result, protocol)

			// Optionally check for security.txt adoption and add to metadata
			if enableSecurityTxtChecks {
				// Only relevant for HTTP/HTTPS (including TLS on 443 treated as HTTPS)
				isWeb := strings.EqualFold(protocol, "http") || strings.EqualFold(protocol, "https") || (strings.EqualFold(protocol, "tls") && portNum == 443)
				if isWeb {
					if name, ok := targetNameMap[key]; ok && name != "" && isDomainName(name) {
						scheme := "http"
						if strings.EqualFold(protocol, "https") || (strings.EqualFold(protocol, "tls") && portNum == 443) {
							scheme = "https"
						}
						secMeta := fetchSecurityTxt(ctx, scheme, name, portNum)
						if secMeta != nil {
							if bannerData.Metadata == nil {
								bannerData.Metadata = make(map[string]interface{})
							}
							bannerData.Metadata["security_txt"] = secMeta
						}
					}
				}
			}

			// Log first few successful matches for verification
			if matchedCount < 3 {
				slog.Info("Processing result", "ip", result.IP, "port", portNum, "service_id", serviceID, "host_id", hostID,
					"banner_len", len(bannerData.Banner), "software", bannerData.Software, "version", bannerData.Version,
					"cert_len", len(bannerData.Certificate), "http_body_len", len(bannerData.HTTPBodyRaw), "protocol", protocol)
			}

			// Only include metadata if it has content
			var metadata map[string]interface{}
			if len(bannerData.Metadata) > 0 {
				metadata = bannerData.Metadata
			}

			// Determine protocol for database (use original protocol name)
			// "https" stays as "https", "tls" on port 443 becomes "https"
			dbProtocol := protocol
			if protocol == "tls" && portNum == 443 {
				dbProtocol = "https"
			}
			// "https" protocol already uses HTTP module, so it should have HTTP response data

			// Send result to channel with context check
			select {
			case resultChan <- grabResult{
				serviceID:      serviceID,
				hostID:         hostID,
				protocol:       dbProtocol, // Use dbProtocol instead of protocol
				port:           portNum,
				banner:         bannerData.Banner,
				software:       bannerData.Software,
				version:        bannerData.Version,
				httpStatusCode: bannerData.HTTPStatusCode,
				httpBodyRaw:    bannerData.HTTPBodyRaw,
				certificate:    bannerData.Certificate,
				metadata:       metadata,
				runGeneration:  runGeneration,
			}:
				scannedCount++
				matchedCount++

				if scannedCount%100 == 0 {
					slog.Info("Results processed", "protocol", protocol, "count", scannedCount, "matched", matchedCount)
				}
			case <-ctx.Done():
				slog.Info("Shutdown requested, stopping result sending", "processed_in_batch", matchedCount)
				goto endResultProcessing
			}
		}
	endResultProcessing:
		if len(results) > 0 {
			slog.Info("Results matched", "batch_start", i, "total_results", len(results), "matched", matchedCount, "unmatched", len(results)-matchedCount)
		} else {
			slog.Debug("Batch returned no results", "batch_start", i, "batch_size", len(batch))
		}

		// Log progress every 10 batches
		if (i/batchSize+1)%10 == 0 {
			slog.Info("Batch progress", "batch_num", i/batchSize+1, "total_batches", totalBatches, "scanned", scannedCount)
		}
	}

	// Close result channel and wait for workers
	close(resultChan)
	if ctx.Err() != nil {
		slog.Info("Shutdown requested, waiting for ingestion workers to finish", "protocol", protocol, "scanned", scannedCount)
	} else {
		slog.Info("Scan completed, waiting for ingestion workers to finish", "protocol", protocol, "scanned", scannedCount)
	}
	wg.Wait()

	if ctx.Err() != nil {
		slog.Info("Protocol processing interrupted", "protocol", protocol, "count", scannedCount)
		return ctx.Err()
	}
	if ingestionFailed.Load() {
		return fmt.Errorf("one or more grab results could not be ingested")
	}
	if batchFailures > 0 {
		return fmt.Errorf("%d zgrab2 batches failed", batchFailures)
	}

	slog.Info("Protocol completed", "protocol", protocol, "count", scannedCount)
	return nil
}

func getDefaultPort(protocol string) int {
	switch strings.ToLower(protocol) {
	// Web protocols
	case "http":
		return 80
	case "https":
		return 443
	case "tls":
		return 443
	// Remote access
	case "ssh":
		return 22
	case "telnet":
		return 23
	// Email protocols
	case "smtp":
		return 25
	case "imap":
		return 143
	case "pop3":
		return 110
	// File transfer
	case "ftp":
		return 21
	// Database protocols
	case "mysql":
		return 3306
	case "postgres":
		return 5432
	case "mongodb":
		return 27017
	case "oracle":
		return 1521
	case "redis":
		return 6379
	// Network protocols
	case "ntp":
		return 123
	// Industrial/SCADA protocols
	case "modbus":
		return 502
	case "bacnet":
		return 47808
	case "fox":
		return 1911
	// File sharing
	case "smb":
		return 445
	default:
		return 0
	}
}

// isDomainName performs a minimal check for domain-like hostnames (not IPs)
func isDomainName(host string) bool {
	if net.ParseIP(host) != nil {
		return false
	}
	return strings.Contains(host, ".")
}

// fetchSecurityTxt attempts to retrieve security.txt from the target.
// It checks /.well-known/security.txt first, then falls back to /security.txt.
// Returns a metadata map describing the result to be embedded into services.metadata.
func fetchSecurityTxt(ctx context.Context, scheme, host string, port int) map[string]interface{} {
	// Build candidate URLs
	hostPort := host
	if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}
	candidates := []string{
		fmt.Sprintf("%s://%s/.well-known/security.txt", scheme, hostPort),
		fmt.Sprintf("%s://%s/security.txt", scheme, hostPort),
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
	}

	type attempt struct {
		URL        string `json:"url"`
		StatusCode int    `json:"status_code"`
		Bytes      int    `json:"bytes"`
		SHA256     string `json:"sha256"`
	}

	var attempts []attempt
	found := false
	var foundAttempt *attempt

	for _, url := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "cakrawala-grabber/1.0 (+security.txt check)")

		resp, err := client.Do(req)
		if err != nil {
			attempts = append(attempts, attempt{URL: url, StatusCode: 0, Bytes: 0, SHA256: ""})
			continue
		}
		func() {
			defer resp.Body.Close()
			limit := int64(128 * 1024) // 128KB cap
			lr := io.LimitReader(resp.Body, limit)
			bodyBytes, _ := io.ReadAll(lr)
			hasher := sha256.New()
			_, _ = hasher.Write(bodyBytes)
			sum := fmt.Sprintf("%x", hasher.Sum(nil))
			at := attempt{URL: url, StatusCode: resp.StatusCode, Bytes: len(bodyBytes), SHA256: sum}
			attempts = append(attempts, at)

			if resp.StatusCode == http.StatusOK && len(bodyBytes) > 0 && !found {
				found = true
				foundAttempt = &at
				// Temporarily stash content length in attempts; we'll refetch for content below
			}
		}()
		if found {
			break
		}
	}

	meta := map[string]interface{}{
		"checked":  true,
		"host":     host,
		"scheme":   scheme,
		"port":     port,
		"attempts": attempts,
		"found":    found,
	}
	if found && foundAttempt != nil {
		meta["url"] = foundAttempt.URL
		meta["status_code"] = foundAttempt.StatusCode
		meta["bytes"] = foundAttempt.Bytes
		meta["sha256"] = foundAttempt.SHA256
		// Re-fetch content once for the found URL to store it (bounded)
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, foundAttempt.URL, nil); err == nil {
			req.Header.Set("User-Agent", "cakrawala-grabber/1.0 (+security.txt check)")
			if resp, err := client.Do(req); err == nil {
				func() {
					defer resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						lr := io.LimitReader(resp.Body, 128*1024)
						bodyBytes, _ := io.ReadAll(lr)
						if len(bodyBytes) > 0 {
							meta["content"] = string(bodyBytes)
							meta["content_length"] = len(bodyBytes)
						}
					}
				}()
			}
		}
	}
	return meta
}

// upsertDomainAndSubdomain ensures rows exist for base domain and subdomain.
// Returns (base_domain_id, subdomain_id)
func upsertDomainAndSubdomain(ctx context.Context, dbPool *db.Pool, pd *domain.ParsedDomain) (int64, int64, error) {
	// Store the full lowercase registrable domain in domain_name. tld remains
	// normalized metadata, while domain_name is the canonical unique key.
	baseDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pd.BaseDomain), "."))
	tld := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pd.TLD), "."))
	fullDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pd.FullDomain), "."))
	if baseDomain == "" || fullDomain == "" {
		return 0, 0, fmt.Errorf("parsed domain has empty base or full domain")
	}

	var baseDomainID int64
	err := dbPool.QueryRow(ctx,
		`INSERT INTO base_domains (domain_name, tld)
		 VALUES ($1, $2)
		 ON CONFLICT (domain_name) DO UPDATE
		 SET tld = EXCLUDED.tld, last_seen = NOW()
		 RETURNING base_domain_id`, baseDomain, tld).Scan(&baseDomainID)
	if err != nil {
		return 0, 0, fmt.Errorf("upsert base domain: %w", err)
	}

	subdomainName := strings.ToLower(strings.TrimSpace(pd.Subdomain))
	if subdomainName == "" {
		subdomainName = "@"
	}
	var subdomainID int64
	err = dbPool.QueryRow(ctx,
		`INSERT INTO subdomains (base_domain_id, full_domain_name, subdomain_name, resolved)
		 VALUES ($1, $2, $3, FALSE)
		 ON CONFLICT (full_domain_name) DO UPDATE
		 SET base_domain_id = EXCLUDED.base_domain_id,
		     subdomain_name = EXCLUDED.subdomain_name,
		     last_seen = NOW()
		 RETURNING subdomain_id`, baseDomainID, fullDomain, subdomainName).Scan(&subdomainID)
	if err != nil {
		return baseDomainID, 0, fmt.Errorf("upsert subdomain: %w", err)
	}
	return baseDomainID, subdomainID, nil
}

// upsertDNSARecords inserts A records into dns_records for a subdomain and marks it resolved.
// It upserts hosts for the provided IP addresses.
func upsertDNSARecords(ctx context.Context, dbPool *db.Pool, subdomainID int64, ips []string) error {
	// Upsert each IP into hosts, then insert dns_records (ON CONFLICT DO NOTHING via unique constraint)
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		var hostID int64
		if err := dbPool.QueryRow(ctx,
			`INSERT INTO hosts (ip_address, last_seen)
			 VALUES ($1, NOW())
			 ON CONFLICT (ip_address) DO UPDATE SET last_seen = NOW()
			 RETURNING host_id`,
			ip).Scan(&hostID); err != nil {
			return err
		}
		// Insert the matching A or AAAA record.
		recordType := "AAAA"
		if parsed.To4() != nil {
			recordType = "A"
		}
		// unique key: (subdomain_id, record_type, record_target, host_id, record_priority, txt_value)
		err := dbPool.Exec(ctx,
			`INSERT INTO dns_records (subdomain_id, record_type, host_id)
				 VALUES ($1, $2, $3)
				 ON CONFLICT DO NOTHING`,
			subdomainID, recordType, hostID)
		if err != nil {
			return err
		}
	}
	// Mark subdomain as resolved
	err := dbPool.Exec(ctx, `UPDATE subdomains SET resolved = TRUE WHERE subdomain_id = $1`, subdomainID)
	return err
}

// getOrCreateHostAndService gets or creates a host and service in the database
// under the shared host/port advisory lock, using the run's write generation
// so the placeholder row never overwrites a fresher observation.
// Returns host_id and service_id.
func getOrCreateHostAndService(ctx context.Context, dbPool *db.Pool, ipAddress string, port int, runGeneration int64) (int64, int64, error) {
	// First, get or create the host
	var hostID int64
	err := dbPool.QueryRow(ctx,
		`INSERT INTO hosts (ip_address, last_seen)
		 VALUES ($1, NOW())
		 ON CONFLICT (ip_address) DO UPDATE SET last_seen = NOW()
		 RETURNING host_id`,
		ipAddress).Scan(&hostID)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to get/create host: %w", err)
	}

	// Then, get or create the service under the same lock and generation
	// contract as every other service write.
	var serviceID int64
	lockID := serviceLockID(hostID, port)
	err = dbPool.QueryRow(ctx,
		`WITH locked AS (
			SELECT pg_advisory_xact_lock($1)
		), updated AS (
			UPDATE services existing
			SET last_seen = NOW(), write_generation = $4, inactive_at = NULL
			FROM locked
			WHERE existing.host_id = $2 AND existing.port = $3
			  AND existing.write_generation <= $4
			  AND NOT EXISTS (
				SELECT 1 FROM services newer
				WHERE newer.host_id = $2 AND newer.port = $3
				  AND newer.write_generation > $4
			  )
			RETURNING existing.service_id
		), inserted AS (
			INSERT INTO services (host_id, port, protocol, last_seen, write_generation, inactive_at)
			SELECT $2, $3, 'tcp', NOW(), $4, NULL
			FROM locked
			WHERE NOT EXISTS (SELECT 1 FROM services WHERE host_id = $2 AND port = $3)
			RETURNING service_id
		)
		SELECT service_id FROM updated
		UNION ALL SELECT service_id FROM inserted
		LIMIT 1`,
		lockID, hostID, port, runGeneration).Scan(&serviceID)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to get/create service: %w", err)
	}

	return hostID, serviceID, nil
}

func getTargets(ctx context.Context, dbPool *db.Pool, port int, targetProtocol string, days int, rescan bool, useDomainForTLS bool, hostFilter string, tldFilter string) (map[string]int64, map[string]int64, map[string]string, error) {
	// Build query condition based on rescan flag
	// For TLS/HTTPS (port 443), optionally join to get domain names
	var query string
	argIndex := 1

	if useDomainForTLS && port == 443 {
		// Join with DNS records to get domain names for TLS/HTTPS
		query = `SELECT host(h.ip_address), s.port, s.service_id, s.host_id,
				COALESCE(sd.full_domain_name, host(h.ip_address)) as target_name
		 FROM services s
		 JOIN hosts h ON s.host_id = h.host_id
		 LEFT JOIN LATERAL (
			 SELECT sd.full_domain_name
			 FROM dns_records dr
			 JOIN subdomains sd ON dr.subdomain_id = sd.subdomain_id
				 WHERE dr.host_id = h.host_id
				   AND dr.inactive_at IS NULL
				   AND dr.record_type IN ('A', 'AAAA')
			 ORDER BY dr.last_resolved DESC
			 LIMIT 1
		 ) sd ON true
		 WHERE s.port = $1
			   AND s.last_seen > (NOW() - $2::interval)
			   AND s.inactive_at IS NULL`
		argIndex = 3
	} else {
		// For non-TLS or when not using domains, just get IP addresses
		query = `SELECT host(h.ip_address), s.port, s.service_id, s.host_id, host(h.ip_address) as target_name
		 FROM services s
		 JOIN hosts h ON s.host_id = h.host_id
		 WHERE s.port = $1
			   AND s.last_seen > (NOW() - $2::interval)
			   AND s.inactive_at IS NULL`
		argIndex = 3
	}

	args := []interface{}{port, fmt.Sprintf("%d days", days)}

	// Add TLD filter if specified
	// TLD filtering requires joining with base_domains through dns_records and subdomains
	if tldFilter != "" {
		// Check if we already have a join for domain names (useDomainForTLS case)
		hasDomainJoin := useDomainForTLS && port == 443

		if hasDomainJoin {
			// Already has the join, extend it to include base_domains and filter by TLD
			query = strings.Replace(query,
				`LEFT JOIN LATERAL (
			 SELECT sd.full_domain_name
			 FROM dns_records dr
			 JOIN subdomains sd ON dr.subdomain_id = sd.subdomain_id
				 WHERE dr.host_id = h.host_id
				   AND dr.inactive_at IS NULL
				   AND dr.record_type IN ('A', 'AAAA')
			 ORDER BY dr.last_resolved DESC
			 LIMIT 1
		 ) sd ON true`,
				fmt.Sprintf(`LEFT JOIN LATERAL (
			 SELECT sd.full_domain_name, bd.tld
			 FROM dns_records dr
			 JOIN subdomains sd ON dr.subdomain_id = sd.subdomain_id
			 JOIN base_domains bd ON sd.base_domain_id = bd.base_domain_id
				 WHERE dr.host_id = h.host_id
				   AND dr.inactive_at IS NULL
				   AND dr.record_type IN ('A', 'AAAA')
			   AND bd.tld = $%d
			 ORDER BY dr.last_resolved DESC
			 LIMIT 1
		 ) sd ON true`, argIndex), 1)
			args = append(args, tldFilter)
			argIndex++
		} else {
			// Need to add the join for TLD filtering (non-TLS cases)
			query = strings.Replace(query,
				`FROM services s
		 JOIN hosts h ON s.host_id = h.host_id
		 WHERE`,
				fmt.Sprintf(`FROM services s
		 JOIN hosts h ON s.host_id = h.host_id
		 LEFT JOIN LATERAL (
			 SELECT sd.full_domain_name, bd.tld
			 FROM dns_records dr
			 JOIN subdomains sd ON dr.subdomain_id = sd.subdomain_id
			 JOIN base_domains bd ON sd.base_domain_id = bd.base_domain_id
				 WHERE dr.host_id = h.host_id
				   AND dr.inactive_at IS NULL
				   AND dr.record_type IN ('A', 'AAAA')
			   AND bd.tld = $%d
			 ORDER BY dr.last_resolved DESC
			 LIMIT 1
		 ) sd ON true
		 WHERE`, argIndex), 1)
			args = append(args, tldFilter)
			argIndex++
		}

		// Add TLD filter condition to ensure we only get services where TLD matches
		// (This is redundant with the subquery filter but ensures correctness)
		query += fmt.Sprintf(` AND sd.tld = $%d`, argIndex)
		args = append(args, tldFilter)
		argIndex++
		slog.Info("Filtering by TLD", "tld", tldFilter)
	}

	// Add host filter if specified (IP address or domain name)
	if hostFilter != "" {
		// Determine if hostFilter is an IP address or domain name
		if net.ParseIP(hostFilter) != nil {
			// It's an IP address - filter by IP
			query += fmt.Sprintf(` AND h.ip_address = $%d`, argIndex)
			args = append(args, hostFilter)
			argIndex++
			slog.Info("Filtering by IP address", "ip", hostFilter)
		} else {
			// It's a domain name - filter by domain
			// Need to join with subdomains to match domain
			if useDomainForTLS && port == 443 {
				// Already have the join, just add the condition
				query += fmt.Sprintf(` AND sd.full_domain_name = $%d`, argIndex)
			} else {
				// Need to add the join for domain filtering
				query = strings.Replace(query,
					`FROM services s
		 JOIN hosts h ON s.host_id = h.host_id
		 WHERE`,
					`FROM services s
		 JOIN hosts h ON s.host_id = h.host_id
		 LEFT JOIN LATERAL (
			 SELECT sd.full_domain_name
			 FROM dns_records dr
			 JOIN subdomains sd ON dr.subdomain_id = sd.subdomain_id
				 WHERE dr.host_id = h.host_id
				   AND dr.record_type IN ('A', 'AAAA')
				   AND dr.inactive_at IS NULL
				 ORDER BY dr.last_resolved DESC
			 LIMIT 1
		 ) sd ON true
		 WHERE`, 1)
				query += fmt.Sprintf(` AND sd.full_domain_name = $%d`, argIndex)
			}
			args = append(args, hostFilter)
			argIndex++
			slog.Info("Filtering by domain name", "domain", hostFilter)
		}
	}

	// If not rescanning, only get services that haven't been grabbed yet for this protocol
	// A service is considered "grabbed" for a protocol if:
	// - There's already a service with the target protocol for this port (e.g., protocol='https' for port 443)
	// - OR the current service (with protocol='tcp') has been grabbed (has banner_raw, http_body_raw, or certificate)
	if !rescan {
		// Exclude services where there's already a service with the target protocol for this port
		// This handles the case where the grabber already created a service with protocol='https' (deleting the 'tcp' one)
		query += fmt.Sprintf(` AND NOT EXISTS (
			SELECT 1 FROM services s2 
			WHERE s2.host_id = s.host_id 
			AND s2.port = s.port 
			AND s2.protocol = $%d
			AND s2.inactive_at IS NULL
		)`, argIndex)
		args = append(args, targetProtocol)
		argIndex++

		// Also exclude services that have been grabbed (have banner data) but still have protocol='tcp'
		// This handles edge cases where the protocol wasn't updated but data was saved
		query += ` AND (
			s.protocol = 'tcp'
			AND s.banner_raw IS NULL 
			AND (s.http_body_raw IS NULL OR s.http_body_raw = '')
			AND (s.certificate IS NULL OR s.certificate = '')
		)`
	}
	// If rescanning, get all services (including those with banners)

	query += ` ORDER BY s.last_seen DESC`

	rows, err := dbPool.Query(ctx, query, args...)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()

	serviceMap := make(map[string]int64)
	hostIDMap := make(map[string]int64)      // Store host_id for UPSERT
	targetNameMap := make(map[string]string) // Map IP:Port -> target_name (domain or IP)
	for rows.Next() {
		var ipAddress string
		var portNum int
		var serviceID int64
		var hostID int64
		var targetName string
		if err := rows.Scan(&ipAddress, &portNum, &serviceID, &hostID, &targetName); err != nil {
			return nil, nil, nil, err
		}
		key := serviceKey(ipAddress, portNum)
		serviceMap[key] = serviceID
		hostIDMap[key] = hostID         // Store host_id for later use
		targetNameMap[key] = targetName // Store target name (domain or IP)
	}

	return serviceMap, hostIDMap, targetNameMap, rows.Err()
}

type targetInfo struct {
	ip         string
	port       string
	serviceID  int64
	key        string
	targetName string // Domain name for TLS/HTTPS, IP address for others
}

func serviceKey(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

// runZGrab2Batch runs zgrab2 for a batch of targets and returns results
// Note: ZGrab2 doesn't have a clean library API, so we use it as a subprocess
// but process results directly in-memory (stdout) without intermediate output files
func runZGrab2Batch(ctx context.Context, protocol string, targets []targetInfo) ([]ZGrabResult, error) {
	// Determine zgrab2 path
	zgrab2Path := os.Getenv("ZGRAB2_PATH")
	if zgrab2Path == "" {
		zgrab2Path = "zgrab2"
	}

	// Create a temporary input CSV file
	tmpFile, err := os.CreateTemp("", "zgrab_batch_*.csv")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	// Write all targets: ip,port format
	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets provided to zgrab2")
	}

	// Write targets in format: ip:port (one per line)
	// zgrab2 expects ip:port format, not ip,port
	for i, target := range targets {
		// zgrab2 input format: ip:port (colon-separated, not comma)
		if _, err := fmt.Fprintln(tmpFile, net.JoinHostPort(target.ip, target.port)); err != nil {
			return nil, err
		}
		if i < 3 {
			slog.Info("ZGrab2 input target", "ip", target.ip, "port", target.port, "format", fmt.Sprintf("%s:%s", target.ip, target.port))
		}
	}

	if err := tmpFile.Sync(); err != nil {
		return nil, fmt.Errorf("failed to sync input file: %w", err)
	}
	tmpFile.Close()

	// Verify file contents by reading first few lines
	slog.Info("Created zgrab2 input file", "file", tmpFile.Name(), "targets", len(targets))
	if verifyFile, err := os.Open(tmpFile.Name()); err == nil {
		scanner := bufio.NewScanner(verifyFile)
		lineNum := 0
		for scanner.Scan() && lineNum < 3 {
			line := scanner.Text()
			slog.Info("ZGrab2 input file line", "line_num", lineNum+1, "content", line)
			lineNum++
		}
		verifyFile.Close()
	}

	// Run zgrab2 with JSON output to stdout (no output file needed)
	// Note: zgrab2 syntax is: zgrab2 <module> --input-file=<file> --output-file=<file>
	// For stdout, use "/dev/stdout" or "-"
	cmd := exec.CommandContext(ctx, zgrab2Path,
		protocol,
		"--input-file="+tmpFile.Name(),
		"--output-file=/dev/stdout", // Output to stdout
	)

	cmdArgs := fmt.Sprintf("%s %s --input-file=%s --output-file=/dev/stdout", zgrab2Path, protocol, tmpFile.Name())
	slog.Info("Running zgrab2", "command", cmdArgs, "protocol", protocol, "input_file", tmpFile.Name())

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	// Read stderr in background
	var stderrBuf strings.Builder
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			// stderr lines may carry credentials/headers/protocol payloads; the
			// buffered output is still available for the exit-code diagnostics
			// below, but line content is not echoed to the log.
			stderrBuf.WriteString(scanner.Text())
			stderrBuf.WriteString("\n")
		}
	}()

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start zgrab2: %w", err)
	}

	// Read all JSON results from stdout (one JSON object per line)
	var results []ZGrabResult
	scanner := bufio.NewScanner(stdout)
	lineCount := 0
	for scanner.Scan() {
		line := scanner.Text()
		lineCount++
		if strings.TrimSpace(line) == "" {
			continue
		}

		var result ZGrabResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			slog.Debug("Failed to parse JSON line", "line_num", lineCount, "error", err, "bytes", len(line))
			continue
		}
		if result.IP != "" {
			results = append(results, result)
			if len(results) <= 3 {
				// Log the structure only; the raw line can carry credentials or
				// protocol payloads.
				dataKeys := make([]string, 0, len(result.Data))
				for k := range result.Data {
					dataKeys = append(dataKeys, k)
				}
				slog.Info("ZGrab2 output result", "ip", result.IP, "port", result.Port, "data_keys", dataKeys, "raw_bytes", len(line))
			}
		} else {
			slog.Debug("ZGrab2 result missing IP", "line_num", lineCount)
		}
	}

	stdoutErr := scanner.Err()
	if stdoutErr != nil {
		slog.Warn("Error reading zgrab2 stdout", "error", stdoutErr)
	}

	// Wait for command to finish
	err = cmd.Wait()
	exitCode := 0
	if err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			exitCode = exitError.ExitCode()
		}
	}

	// Wait for stderr reading to complete
	<-stderrDone
	stderrOutput := strings.TrimSpace(stderrBuf.String())
	if stderrOutput != "" {
		slog.Warn("ZGrab2 produced stderr output", "bytes", len(stderrOutput))
	}

	slog.Info("ZGrab2 completed", "exit_code", exitCode, "stdout_lines", lineCount, "results", len(results), "targets_sent", len(targets))

	if exitCode != 0 {
		slog.Warn("ZGrab2 exited with non-zero code", "exit_code", exitCode, "protocol", protocol, "targets", len(targets), "stderr_bytes", len(stderrOutput))
		return results, fmt.Errorf("zgrab2 %s exited with code %d", protocol, exitCode)
	}
	if stdoutErr != nil {
		return results, fmt.Errorf("read zgrab2 output: %w", stdoutErr)
	}

	if len(results) == 0 && lineCount == 0 {
		slog.Warn("ZGrab2 returned no output", "protocol", protocol, "targets", len(targets), "exit_code", exitCode, "stderr_bytes", len(stderrOutput))
	}

	return results, nil
}

type ZGrabResult struct {
	IP   string                 `json:"ip"`
	Port int                    `json:"port"`
	Data map[string]interface{} `json:"data"`
}

type bannerData struct {
	Banner         string
	Software       string
	Version        string
	HTTPStatusCode *int                   // HTTP status code (nil if not applicable)
	HTTPBodyRaw    string                 // Raw HTTP response body (for HTTP/HTTPS only)
	Certificate    string                 // Raw certificate (base64-encoded) for TLS/SSL connections
	Metadata       map[string]interface{} // Protocol-specific metadata (JSONB)
}

func extractBannerData(result *ZGrabResult, protocol string) bannerData {
	data := bannerData{
		Metadata: make(map[string]interface{}),
	}

	protocolLower := strings.ToLower(protocol)

	// Log RAW response from zgrab2 for debugging - this shows us the actual structure
	// Only log first 5 results to avoid spam, but this is critical for debugging
	if atomic.AddInt64(&rawResponseLogCount, 1) <= 5 {
		dataKeys := make([]string, 0, len(result.Data))
		for k := range result.Data {
			dataKeys = append(dataKeys, k)
		}
		dataBytes := 0
		if rawJSON, err := json.Marshal(result.Data); err == nil {
			dataBytes = len(rawJSON)
		}
		slog.Info("ZGrab2 response received", "ip", result.IP, "port", result.Port, "protocol", protocol, "data_keys", dataKeys, "data_bytes", dataBytes)
	}

	// Log what we're working with for debugging
	if len(result.Data) == 0 {
		slog.Debug("ZGrab2 result has no data", "ip", result.IP, "port", result.Port, "protocol", protocol)
		return data
	}

	// First, try to find the protocol data
	protocolData, ok := result.Data[protocolLower]
	if !ok {
		// Try common variations
		// For "https", HTTP module stores data under "http" key
		// For "tls", TLS module stores data under "tls" key
		variations := []string{protocolLower}
		if protocolLower == "https" {
			variations = append(variations, "http", "tls") // HTTP module uses "http" key
		} else if protocolLower == "http" {
			variations = append(variations, "https") // Try https as fallback
		} else if protocolLower == "tls" {
			variations = append(variations, "https") // Try https as fallback
		} else {
			variations = append(variations, "http", "https", "tls") // Generic fallback
		}
		for _, variant := range variations {
			if pd, found := result.Data[variant]; found {
				protocolData = pd
				ok = true
				slog.Info("Found protocol data using variant", "protocol", protocol, "variant", variant, "ip", result.IP, "port", result.Port)
				break
			}
		}

		if !ok {
			// Try to extract from any available protocol data
			availableKeys := make([]string, 0, len(result.Data))
			for k := range result.Data {
				availableKeys = append(availableKeys, k)
			}
			slog.Debug("Protocol not found in data, trying any available", "protocol", protocol, "available_keys", strings.Join(availableKeys, ", "))

			for key, val := range result.Data {
				if protocolMap, ok := val.(map[string]interface{}); ok {
					if resultData, ok := protocolMap["result"].(map[string]interface{}); ok {
						if bannerBytes, err := json.Marshal(resultData); err == nil {
							data.Banner = string(bannerBytes)
							slog.Debug("Extracted banner from fallback protocol", "protocol_key", key)
						}
					}
					break
				}
			}
			return data
		}
	}

	protocolMap, ok := protocolData.(map[string]interface{})
	if !ok {
		return data
	}

	// Based on zgrab2 library source code analysis:
	// - Scanner.Scan() returns the ScanResults struct directly (not wrapped)
	// - convertScanResult stores it directly under protocol key
	// - So protocolMap IS the result data (no nested "result" field)
	// Exception: Some modules might wrap it, so we check both
	resultData := protocolMap
	hasResult := true

	// Check if it's nested in "result" field (some legacy modules might do this)
	if nestedResult, ok := protocolMap["result"].(map[string]interface{}); ok {
		resultData = nestedResult
	}

	switch protocolLower {
	case "http", "https":
		resultDataKeys := make([]string, 0, len(resultData))
		for k := range resultData {
			resultDataKeys = append(resultDataKeys, k)
		}
		slog.Info("Processing HTTP/HTTPS protocol", "ip", result.IP, "port", result.Port, "protocol", protocolLower, "hasResult", hasResult, "resultData_keys", resultDataKeys)

		// DEBUG: Log resultData structure metadata only; full JSON can carry
		// credentials or protocol payloads.
		if atomic.AddInt64(&rawResponseLogCount, 1) <= 3 {
			resultDataBytes := 0
			if rawJSON, err := json.Marshal(resultData); err == nil {
				resultDataBytes = len(rawJSON)
			}
			slog.Info("DEBUG: HTTP/HTTPS resultData structure", "ip", result.IP, "port", result.Port, "resultData_keys", resultDataKeys, "resultData_bytes", resultDataBytes)
		}

		if hasResult {
			_, hasResponse := resultData["response"].(map[string]interface{})
			if !hasResponse {
				// Log what keys are available in resultData
				slog.Info("HTTP/HTTPS result missing 'response' key", "ip", result.IP, "port", result.Port, "resultData_keys", resultDataKeys)
				// DEBUG: log field types/keys only, never values.
				if atomic.LoadInt64(&rawResponseLogCount) <= 3 {
					for key, val := range resultData {
						slog.Info("DEBUG: resultData field", "key", key, "type", fmt.Sprintf("%T", val))
					}
				}
			}
			if response, ok := resultData["response"].(map[string]interface{}); ok {
				responseKeysForLog := make([]string, 0, len(response))
				for k := range response {
					responseKeysForLog = append(responseKeysForLog, k)
				}
				slog.Info("Found HTTP response object", "ip", result.IP, "port", result.Port, "response_keys", responseKeysForLog)

				// Extract HTTP status code - try multiple field names
				var statusInt *int

				// First, try status_code (numeric)
				if statusCode, ok := response["status_code"].(float64); ok {
					val := int(statusCode)
					statusInt = &val
					slog.Debug("Extracted status code from status_code field", "ip", result.IP, "port", result.Port, "status", val)
				} else if statusCode, ok := response["status_code"].(int); ok {
					statusInt = &statusCode
					slog.Debug("Extracted status code from status_code field (int)", "ip", result.IP, "port", result.Port, "status", statusCode)
				} else if statusLine, ok := response["status_line"].(string); ok && statusLine != "" {
					// Parse status_line like "400 Bad Request" or "200 OK"
					// Extract the numeric part at the beginning
					parts := strings.Fields(statusLine)
					if len(parts) > 0 {
						if code, err := strconv.Atoi(parts[0]); err == nil {
							statusInt = &code
							slog.Debug("Extracted status code from status_line", "ip", result.IP, "port", result.Port, "status_line", statusLine, "status", code)
						} else {
							slog.Debug("Failed to parse status code from status_line", "ip", result.IP, "port", result.Port, "status_line", statusLine, "error", err)
						}
					}
				} else if status, ok := response["status"].(string); ok && status != "" {
					// Try parsing "status" field if it's a string like "200 OK"
					parts := strings.Fields(status)
					if len(parts) > 0 {
						if code, err := strconv.Atoi(parts[0]); err == nil {
							statusInt = &code
							slog.Debug("Extracted status code from status field", "ip", result.IP, "port", result.Port, "status", status, "code", code)
						}
					}
				} else if status, ok := response["status"].(float64); ok {
					// Try status as numeric
					val := int(status)
					statusInt = &val
					slog.Debug("Extracted status code from status field (numeric)", "ip", result.IP, "port", result.Port, "status", val)
				}

				if statusInt != nil {
					data.HTTPStatusCode = statusInt
					slog.Info("Extracted HTTP status code", "ip", result.IP, "port", result.Port, "status_code", *statusInt)
				} else {
					slog.Info("HTTP status code not found in response", "ip", result.IP, "port", result.Port, "available_keys", responseKeysForLog)
				}

				// Extract Server header
				if headers, ok := response["headers"].(map[string]interface{}); ok {
					if server, ok := headers["Server"].(string); ok {
						data.Software = server
						// Try to extract version from server string
						parts := strings.Split(server, "/")
						if len(parts) == 2 {
							data.Software = parts[0]
							data.Version = parts[1]
						}
					}
					// Store other useful headers in metadata
					if xPoweredBy, ok := headers["X-Powered-By"].(string); ok {
						data.Metadata["x_powered_by"] = xPoweredBy
					}
					if contentType, ok := headers["Content-Type"].(string); ok {
						data.Metadata["content_type"] = contentType
					}
				}

				// Extract raw HTTP body/HTML content - zgrab2 may use different field names
				// Check multiple possible field names: body_text, body, BodyText, Body, html, content, data
				var bodyStr string
				responseKeys := make([]string, 0, len(response))
				for k := range response {
					responseKeys = append(responseKeys, k)
				}

				// DEBUG: log response structure metadata only; full JSON can
				// carry credentials or protocol payloads.
				if atomic.LoadInt64(&rawResponseLogCount) <= 3 {
					responseBytes := 0
					if rawJSON, err := json.Marshal(response); err == nil {
						responseBytes = len(rawJSON)
					}
					slog.Info("DEBUG: HTTP response object structure", "ip", result.IP, "port", result.Port, "response_keys", responseKeys, "response_bytes", responseBytes)
				}

				// Try different field names in order of likelihood (zgrab2 HTTP module typically uses "body_text")
				// Priority order: body_text > BodyText > body > Body > html > content > data > body_bytes
				// NOTE: zgrab2 HTTP module stores body in "body" field (not "body_text") when body is captured
				bodyFieldCandidates := []string{
					"body", "Body", // zgrab2 HTTP module uses "body" field
					"body_text", "BodyText", // Alternative field names
					"html", "Html", "HTML", // Some modules might store HTML directly
					"content", "Content", // Generic content field
					"data", "Data", // Generic data field
					"body_bytes", "BodyBytes", // Byte array versions
				}

				found := false
				for _, key := range bodyFieldCandidates {
					if val, ok := response[key]; ok {
						valType := fmt.Sprintf("%T", val)
						slog.Info("DEBUG: Checking body field candidate", "field", key, "exists", true, "type", valType, "ip", result.IP, "port", result.Port)
						switch v := val.(type) {
						case string:
							if v != "" {
								bodyStr = v
								found = true
								slog.Info("Found HTTP body/HTML in field (string)", "field", key, "ip", result.IP, "port", result.Port, "len", len(v))
								break
							} else {
								slog.Info("DEBUG: Field exists but is empty string", "field", key, "ip", result.IP, "port", result.Port)
							}
						case []byte:
							if len(v) > 0 {
								bodyStr = string(v)
								found = true
								slog.Info("Found HTTP body/HTML in field (bytes)", "field", key, "ip", result.IP, "port", result.Port, "len", len(v))
								break
							} else {
								slog.Info("DEBUG: Field exists but is empty bytes", "field", key, "ip", result.IP, "port", result.Port)
							}
						default:
							slog.Info("DEBUG: Field exists but wrong type", "field", key, "type", valType, "ip", result.IP, "port", result.Port)
						}
					} else {
						slog.Debug("DEBUG: Body field candidate not found", "field", key, "ip", result.IP, "port", result.Port)
					}
					if found {
						break
					}
				}

				// If still not found, try to find any field that might contain HTML/body data
				// Look for fields that contain HTML-like content (contains <html, <body, <div, etc.)
				if !found {
					slog.Info("DEBUG: Body not found in standard fields, searching all response fields", "ip", result.IP, "port", result.Port, "response_keys", responseKeys)
					for key, val := range response {
						var candidateStr string
						switch v := val.(type) {
						case string:
							if v != "" && len(v) > 10 { // Only check non-empty strings with reasonable length
								candidateStr = v
								slog.Info("DEBUG: Checking response field for HTML", "field", key, "type", "string", "len", len(v), "ip", result.IP, "port", result.Port)
							}
						case []byte:
							if len(v) > 10 {
								candidateStr = string(v)
								slog.Info("DEBUG: Checking response field for HTML", "field", key, "type", "[]byte", "len", len(v), "ip", result.IP, "port", result.Port)
							}
						}

						if candidateStr != "" {
							// Check if it looks like HTML content
							lowerCandidate := strings.ToLower(candidateStr)
							if strings.Contains(lowerCandidate, "<html") ||
								strings.Contains(lowerCandidate, "<body") ||
								strings.Contains(lowerCandidate, "<div") ||
								strings.Contains(lowerCandidate, "<title") ||
								strings.Contains(lowerCandidate, "<head") {
								bodyStr = candidateStr
								found = true
								slog.Info("Found HTML content in field (by content detection)", "field", key, "ip", result.IP, "port", result.Port, "len", len(candidateStr))
								break
							}
						}
					}

					// If still not found, check if body might be in resultData (not in response)
					if !found {
						slog.Info("DEBUG: Body not found in response object, checking resultData", "ip", result.IP, "port", result.Port)
						for key, val := range resultData {
							if key == "response" {
								continue // Already checked
							}
							var candidateStr string
							switch v := val.(type) {
							case string:
								if v != "" && len(v) > 10 {
									candidateStr = v
									slog.Info("DEBUG: Checking resultData field for body", "field", key, "type", "string", "len", len(v), "ip", result.IP, "port", result.Port)
								}
							case []byte:
								if len(v) > 10 {
									candidateStr = string(v)
									slog.Info("DEBUG: Checking resultData field for body", "field", key, "type", "[]byte", "len", len(v), "ip", result.IP, "port", result.Port)
								}
							}

							if candidateStr != "" {
								lowerCandidate := strings.ToLower(candidateStr)
								if strings.Contains(lowerCandidate, "<html") ||
									strings.Contains(lowerCandidate, "<body") ||
									strings.Contains(lowerCandidate, "<div") ||
									strings.Contains(lowerCandidate, "<title") ||
									strings.Contains(lowerCandidate, "<head") {
									bodyStr = candidateStr
									found = true
									slog.Info("Found HTML content in resultData field (by content detection)", "field", key, "ip", result.IP, "port", result.Port, "len", len(candidateStr))
									break
								}
							}
						}
					}
				}

				if bodyStr != "" {
					// Save raw HTTP body/HTML content - this is the complete HTML document
					// No truncation - save the full response body as received from zgrab2
					data.HTTPBodyRaw = bodyStr

					// Check if it's HTML content (like the example: <!DOCTYPE html>, <html>, <body>, etc.)
					isHTML := false
					lowerBody := strings.ToLower(bodyStr)
					if strings.Contains(lowerBody, "<!doctype html") ||
						strings.Contains(lowerBody, "<html") ||
						strings.Contains(lowerBody, "<body") ||
						strings.Contains(lowerBody, "<head") {
						isHTML = true
						data.Metadata["is_html"] = true

						// Try to extract title from HTML
						title := extractHTMLTitle(bodyStr)
						if title != "" {
							data.Metadata["title"] = title
						}

						// Extract additional HTML metadata
						if strings.Contains(lowerBody, "<meta") {
							data.Metadata["has_meta_tags"] = true
						}

						// Log HTML detection for first few results
						if atomic.LoadInt64(&httpBodyLogCount) < 5 {
							slog.Info("Detected HTML content in HTTP response",
								"ip", result.IP,
								"port", result.Port,
								"body_len", len(bodyStr),
								"has_doctype", strings.Contains(lowerBody, "<!doctype"),
								"has_html_tag", strings.Contains(lowerBody, "<html"),
								"has_body_tag", strings.Contains(lowerBody, "<body"))
						}
					}

					// Log extraction at INFO level for verification (first few results)
					// This confirms the full HTML body is being extracted and saved
					if atomic.AddInt64(&httpBodyLogCount, 1) <= 10 {
						slog.Info("Extracted HTTP body/HTML (full content saved)",
							"ip", result.IP,
							"port", result.Port,
							"body_len", len(bodyStr),
							"is_html", isHTML,
							"note", "Full HTML document saved to http_body_raw column")
					}
				} else {
					// Log available keys/field types only; values can carry
					// credentials or protocol payloads.
					fieldTypes := make(map[string]string, len(response))
					for k, v := range response {
						fieldTypes[k] = fmt.Sprintf("%T", v)
					}
					slog.Info("HTTP body not found - debugging", "ip", result.IP, "port", result.Port, "response_keys", responseKeys, "response_field_types", fieldTypes)
				}

				// Extract TLS certificate information if available
				if tls, ok := resultData["tls"].(map[string]interface{}); ok {
					tlsInfo := extractTLSInfo(tls)
					if len(tlsInfo) > 0 {
						data.Metadata["tls"] = tlsInfo
					}
					// Extract raw certificate if available
					if certRaw, ok := tlsInfo["certificate_raw"].(string); ok && certRaw != "" {
						data.Certificate = certRaw
					}
				}

				// Store full response as banner (but ensure we have the complete raw result)
				// First try to store the complete protocol data (resultData) which contains everything
				if bannerBytes, err := json.Marshal(resultData); err == nil {
					data.Banner = string(bannerBytes)
					slog.Debug("Stored complete raw zgrab2 result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
				} else {
					// Fallback: store just the response if full resultData marshaling fails
					if bannerBytes, err := json.Marshal(response); err == nil {
						data.Banner = string(bannerBytes)
						slog.Debug("Stored HTTP response in banner (fallback)", "ip", result.IP, "port", result.Port)
					}
				}
			}
		}
	case "ssh":
		if hasResult {
			// SSH module returns banner in "banner" field
			if banner, ok := resultData["banner"].(string); ok {
				// Extract software and version from SSH banner for structured fields
				// Format: SSH-2.0-OpenSSH_8.0
				if strings.HasPrefix(banner, "SSH-") {
					parts := strings.Split(banner, "-")
					if len(parts) >= 3 {
						data.Software = parts[2]
						if len(parts) >= 4 {
							data.Version = parts[3]
						}
					}
				}
			} else {
				// Log available keys for debugging if banner not found
				availableKeys := make([]string, 0, len(resultData))
				for k := range resultData {
					availableKeys = append(availableKeys, k)
				}
				slog.Debug("SSH result missing banner field", "ip", result.IP, "port", result.Port, "available_keys", availableKeys)
			}
			// Try to extract version from separate field if available
			if version, ok := resultData["version"].(string); ok && data.Version == "" {
				data.Version = version
			}

			// Extract SSH-specific metadata
			if hostKey, ok := resultData["host_key"].(map[string]interface{}); ok {
				if fingerprint, ok := hostKey["fingerprint"].(string); ok {
					data.Metadata["host_key_fingerprint"] = fingerprint
				}
			}
			if kex, ok := resultData["kex"].(map[string]interface{}); ok {
				if algorithms, ok := kex["kex_algorithms"].(string); ok {
					data.Metadata["kex_algorithms"] = algorithms
				}
			}

			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw SSH result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal SSH resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		} else {
			protocolKeys := make([]string, 0, len(protocolMap))
			for k := range protocolMap {
				protocolKeys = append(protocolKeys, k)
			}
			slog.Debug("SSH result has no result field", "ip", result.IP, "port", result.Port, "protocol_map_keys", protocolKeys)
		}
	case "tls":
		if hasResult {
			// For TLS protocol, resultData IS the TLS result (stored under "tls" key in convertScanResult)
			// So we check resultData directly for handshake_log
			// Also check if it's nested under "tls" key (for subprocess mode)
			var tlsData map[string]interface{}
			if tls, ok := resultData["tls"].(map[string]interface{}); ok {
				// Nested structure (subprocess mode)
				tlsData = tls
			} else {
				// Direct structure (library mode) - resultData IS the TLS result
				tlsData = resultData
			}

			// Extract TLS information using extractTLSInfo
			tlsInfo := extractTLSInfo(tlsData)
			if len(tlsInfo) > 0 {
				data.Metadata["tls"] = tlsInfo
			}
			// Extract raw certificate if available
			if certRaw, ok := tlsInfo["certificate_raw"].(string); ok && certRaw != "" {
				data.Certificate = certRaw
				slog.Debug("Extracted certificate", "ip", result.IP, "port", result.Port, "cert_len", len(certRaw))
			}

			// Store full result as banner (always save banner)
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
			} else {
				// Fallback: if marshaling fails, at least save a minimal banner
				data.Banner = fmt.Sprintf(`{"protocol":"tls","ip":"%s","port":%d}`, result.IP, result.Port)
			}
		}
	case "smtp", "imap", "pop3":
		if hasResult {
			// Log available keys for debugging (use INFO for first few to see what's happening)
			availableKeys := make([]string, 0, len(resultData))
			for k := range resultData {
				availableKeys = append(availableKeys, k)
			}
			// Log first result at INFO level to see structure
			if len(availableKeys) > 0 {
				slog.Info("Email protocol result keys", "protocol", protocol, "ip", result.IP, "port", result.Port, "keys", availableKeys)
			}

			// Try to extract software from common fields for structured data
			if banner, ok := resultData["banner"].(string); ok {
				data.Software = extractSoftwareFromBanner(banner)
			} else if greeting, ok := resultData["greeting"].(string); ok {
				// Some email servers use "greeting" instead of "banner"
				data.Software = extractSoftwareFromBanner(greeting)
			} else if response, ok := resultData["response"].(string); ok {
				// Some use "response"
				data.Software = extractSoftwareFromBanner(response)
			}

			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw email protocol result in banner", "protocol", protocol, "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal email protocol resultData for banner", "protocol", protocol, "ip", result.IP, "port", result.Port, "error", err)
			}
		} else {
			protocolKeys := make([]string, 0, len(protocolMap))
			for k := range protocolMap {
				protocolKeys = append(protocolKeys, k)
			}
			slog.Debug("Email protocol result has no result field", "protocol", protocol, "ip", result.IP, "port", result.Port, "protocol_map_keys", protocolKeys)
		}
	case "ftp":
		if hasResult {
			// Log available keys for debugging (use INFO for first few to see what's happening)
			availableKeys := make([]string, 0, len(resultData))
			for k := range resultData {
				availableKeys = append(availableKeys, k)
			}
			// Log first result at INFO level to see structure
			if len(availableKeys) > 0 {
				slog.Info("FTP result keys", "ip", result.IP, "port", result.Port, "keys", availableKeys)
			}

			// Try to extract software from common fields for structured data
			if banner, ok := resultData["banner"].(string); ok {
				data.Software = extractSoftwareFromBanner(banner)
			} else if welcome, ok := resultData["welcome"].(string); ok {
				// Some FTP servers use "welcome" instead of "banner"
				data.Software = extractSoftwareFromBanner(welcome)
			} else if response, ok := resultData["response"].(string); ok {
				// Some use "response"
				data.Software = extractSoftwareFromBanner(response)
			} else if bannerMsg, ok := resultData["banner_message"].(string); ok {
				// Some use "banner_message"
				data.Software = extractSoftwareFromBanner(bannerMsg)
			}

			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw FTP result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal FTP resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		} else {
			protocolKeys := make([]string, 0, len(protocolMap))
			for k := range protocolMap {
				protocolKeys = append(protocolKeys, k)
			}
			slog.Debug("FTP result has no result field", "ip", result.IP, "port", result.Port, "protocol_map_keys", protocolKeys)
		}
	case "mysql":
		// MySQL: ScanResults has server_version field
		// Structure: {protocol_version: 10, server_version: "5.7.30", ...}
		if hasResult {
			if serverVersion, ok := resultData["server_version"].(string); ok && serverVersion != "" {
				data.Version = serverVersion
				data.Software = "MySQL"
			}
			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw MySQL result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal MySQL resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	case "postgres":
		// PostgreSQL: Results has supported_versions field
		// Structure: {supported_versions: "...", tls: {...}, ...}
		if hasResult {
			if supportedVersions, ok := resultData["supported_versions"].(string); ok && supportedVersions != "" {
				data.Version = supportedVersions
				data.Software = "PostgreSQL"
			}
			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw PostgreSQL result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal PostgreSQL resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	case "mongodb":
		// MongoDB: Result has build_info field
		// Structure: {is_master: {...}, build_info: {version: "...", ...}, ...}
		if hasResult {
			if buildInfo, ok := resultData["build_info"].(map[string]interface{}); ok {
				if version, ok := buildInfo["version"].(string); ok {
					data.Version = version
				}
				data.Software = "MongoDB"
			}
			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw MongoDB result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal MongoDB resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	case "redis":
		// Redis: Result has ping_response and info_response fields
		// Structure: {ping_response: "PONG", info_response: "...", ...}
		if hasResult {
			if infoResponse, ok := resultData["info_response"].(string); ok && infoResponse != "" {
				// Extract version from INFO response for structured data
				lines := strings.Split(infoResponse, "\n")
				for _, line := range lines {
					if strings.HasPrefix(line, "redis_version:") {
						parts := strings.Split(line, ":")
						if len(parts) >= 2 {
							data.Version = strings.TrimSpace(parts[1])
						}
					}
				}
			}
			data.Software = "Redis"

			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw Redis result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal Redis resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	case "oracle":
		// Oracle: Store full result as banner
		if hasResult {
			// Try to extract any version/software fields generically for structured data
			if version, ok := resultData["version"].(string); ok {
				data.Version = version
			}
			if software, ok := resultData["software"].(string); ok {
				data.Software = software
			}
			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw Oracle result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal Oracle resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	case "telnet":
		if hasResult {
			// Extract software from banner for structured data
			if banner, ok := resultData["banner"].(string); ok {
				data.Software = extractSoftwareFromBanner(banner)
			}

			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw Telnet result in banner", "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal Telnet resultData for banner", "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	case "ntp", "modbus", "bacnet", "fox", "smb":
		// For other protocols, store the full result as banner
		if hasResult {
			// Try to extract any version/software fields generically for structured data
			if version, ok := resultData["version"].(string); ok {
				data.Version = version
			}
			if software, ok := resultData["software"].(string); ok {
				data.Software = software
			}
			// ALWAYS store complete raw resultData as banner to preserve all raw zgrab2 data
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw protocol result in banner", "protocol", protocol, "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal protocol resultData for banner", "protocol", protocol, "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	default:
		// Generic fallback: ALWAYS store complete raw result as banner
		if hasResult {
			if bannerBytes, err := json.Marshal(resultData); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored complete raw result in banner (default case)", "protocol", protocol, "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal resultData for banner (default case)", "protocol", protocol, "ip", result.IP, "port", result.Port, "error", err)
			}
		} else {
			// Store entire protocol map if no result field
			if bannerBytes, err := json.Marshal(protocolMap); err == nil {
				data.Banner = string(bannerBytes)
				slog.Debug("Stored protocol map in banner (no result field)", "protocol", protocol, "ip", result.IP, "port", result.Port, "banner_len", len(data.Banner))
			} else {
				slog.Warn("Failed to marshal protocolMap for banner", "protocol", protocol, "ip", result.IP, "port", result.Port, "error", err)
			}
		}
	}

	return data
}

// extractSoftwareFromBanner tries to extract software name from banner text
func extractSoftwareFromBanner(banner string) string {
	banner = strings.TrimSpace(banner)
	if banner == "" {
		return ""
	}

	// Common patterns
	patterns := []string{
		"OpenSSH", "Apache", "nginx", "IIS", "Microsoft", "PostgreSQL",
		"MySQL", "MongoDB", "Redis", "vsftpd", "ProFTPD", "Sendmail",
	}

	bannerLower := strings.ToLower(banner)
	for _, pattern := range patterns {
		if strings.Contains(bannerLower, strings.ToLower(pattern)) {
			return pattern
		}
	}

	// If no pattern matches, return first word (up to 20 chars)
	words := strings.Fields(banner)
	if len(words) > 0 && len(words[0]) <= 20 {
		return words[0]
	}

	return ""
}

// extractHTMLTitle extracts the title from HTML content
func extractHTMLTitle(body string) string {
	// Simple regex-free extraction
	titleStart := strings.Index(strings.ToLower(body), "<title>")
	if titleStart == -1 {
		return ""
	}
	titleStart += 7 // length of "<title>"
	titleEnd := strings.Index(strings.ToLower(body[titleStart:]), "</title>")
	if titleEnd == -1 {
		return ""
	}
	title := strings.TrimSpace(body[titleStart : titleStart+titleEnd])
	// Limit title length
	if len(title) > 500 {
		title = title[:500]
	}
	return title
}

// extractTLSInfo extracts TLS certificate and connection information
func extractTLSInfo(tls map[string]interface{}) map[string]interface{} {
	info := make(map[string]interface{})

	// Extract TLS version
	if version, ok := tls["version"].(string); ok {
		info["version"] = version
	}

	// Extract certificate information
	// Structure: tls.handshake_log.server_certificates.certificate.raw ([]byte, JSON-marshaled as base64 string)
	// Reference: github.com/zmap/zcrypto/tls/tls_handshake.go
	// - SimpleCertificate has Raw []byte (JSON: base64 string) and Parsed *x509.Certificate
	// - Certificates has Certificate SimpleCertificate and Chain []SimpleCertificate
	if handshake, ok := tls["handshake_log"].(map[string]interface{}); ok {
		if serverCertificates, ok := handshake["server_certificates"].(map[string]interface{}); ok {
			// Extract main certificate (leaf certificate)
			if certificate, ok := serverCertificates["certificate"].(map[string]interface{}); ok {
				// Extract raw certificate ([]byte is JSON-marshaled as base64-encoded string)
				// The "raw" field is []byte in Go, but becomes a base64 string in JSON
				if raw, ok := certificate["raw"].(string); ok && raw != "" {
					info["certificate_raw"] = raw
				}
				if parsed, ok := certificate["parsed"].(map[string]interface{}); ok {
					// Extract Common Name
					if subject, ok := parsed["subject"].(map[string]interface{}); ok {
						if cn, ok := subject["common_name"].(string); ok {
							info["certificate_cn"] = cn
						}
					}
					// Extract Issuer
					if issuer, ok := parsed["issuer"].(map[string]interface{}); ok {
						if cn, ok := issuer["common_name"].(string); ok {
							info["certificate_issuer"] = cn
						}
					}
					// Extract validity dates
					if validity, ok := parsed["validity"].(map[string]interface{}); ok {
						if notBefore, ok := validity["not_before"].(string); ok {
							info["certificate_valid_from"] = notBefore
						}
						if notAfter, ok := validity["not_after"].(string); ok {
							info["certificate_valid_to"] = notAfter
						}
					}
				}
			}
			// Note: Chain certificates are available in serverCertificates["chain"] if needed
			// For now, we only save the leaf certificate (main certificate)
		}
		// Extract cipher suite
		if cipherSuite, ok := handshake["cipher_suite"].(string); ok {
			info["cipher"] = cipherSuite
		}
	}

	return info
}

type grabResult struct {
	serviceID      int64
	hostID         int64
	protocol       string
	port           int
	banner         string
	software       string
	version        string
	httpStatusCode *int
	httpBodyRaw    string
	certificate    string
	metadata       map[string]interface{}
	runGeneration  int64
}

// serviceUpsertItem holds one pending services write plus how many times it's
// already failed, so failed writes can be retried instead of silently dropped.
type serviceUpsertItem struct {
	hostID         int64
	protocol       string
	port           int
	banner         string
	software       string
	version        string
	httpStatusCode *int
	httpBodyRaw    string
	metadataJSON   []byte
	certificate    string
	attempts       int
	runGeneration  int64
}

// serviceLockID is retained as a local alias for callers/tests while the
// actual key implementation lives in the shared database package.
func serviceLockID(hostID int64, port int) int64 {
	return db.ServiceLockID(hostID, port)
}

const insertServiceSQL = `INSERT INTO services (host_id, port, protocol, banner_raw, software, version, http_status_code, http_body_raw, certificate, metadata, last_seen, write_generation, inactive_at)
	VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''), $7, NULLIF($8, ''), NULLIF($9, ''), $10, NOW(), $11, NULL)
	ON CONFLICT (host_id, port, protocol) DO UPDATE SET
		banner_raw = EXCLUDED.banner_raw,
		software = EXCLUDED.software,
		version = EXCLUDED.version,
		http_status_code = EXCLUDED.http_status_code,
		http_body_raw = EXCLUDED.http_body_raw,
		certificate = EXCLUDED.certificate,
		metadata = EXCLUDED.metadata,
		last_seen = NOW(),
		write_generation = EXCLUDED.write_generation,
		inactive_at = NULL
	WHERE services.write_generation <= EXCLUDED.write_generation`

// upsertService replaces any existing row for (host_id, port) that has a
// different protocol (e.g. the scanner's generic 'tcp' placeholder becoming
// 'https' once grabber identifies it) and writes/updates the current one.
// The delete and insert run inside one explicit transaction guarded by a
// pg_advisory_xact_lock keyed on (host_id, port), so two grabber processes
// running different --protocol values against overlapping targets can't
// race each other's delete against the other's insert. Both statements are
// also conditional on the run's write generation: a delayed older run can
// never delete or overwrite a row written by a newer run. A no-op result
// (stale write) is committed as success, not retried.
func upsertService(ctx context.Context, dbPool *db.Pool, item serviceUpsertItem) error {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) // no-op once committed

	lockID := serviceLockID(item.hostID, item.port)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockID); err != nil {
		return fmt.Errorf("acquire lock: %w", err)
	}

	if _, err := tx.Exec(ctx,
		`DELETE FROM services old
		 WHERE old.host_id = $1 AND old.port = $2 AND old.protocol != $3
		   AND old.write_generation <= $4
		   AND NOT EXISTS (
			   SELECT 1 FROM services newer
			   WHERE newer.host_id = $1 AND newer.port = $2
				 AND newer.write_generation > $4
		   )`,
		item.hostID, item.port, item.protocol, item.runGeneration,
	); err != nil {
		return fmt.Errorf("delete old protocol row: %w", err)
	}

	if _, err := tx.Exec(ctx, insertServiceSQL,
		item.hostID, item.port, item.protocol, item.banner, item.software, item.version,
		item.httpStatusCode, item.httpBodyRaw, item.certificate, item.metadataJSON,
		item.runGeneration,
	); err != nil {
		return fmt.Errorf("upsert service: %w", err)
	}

	return tx.Commit(ctx)
}

func updateWorker(ctx context.Context, dbPool *db.Pool, resultChan <-chan grabResult, wg *sync.WaitGroup, runGeneration int64, ingestionFailed *atomic.Bool) {
	defer wg.Done()

	const batchSize = 5
	const flushInterval = 5 * time.Second // Flush batch every 5 seconds even if not full
	const maxAttempts = 3                 // drop an item only after repeated failures, not on the first hiccup

	var pending []serviceUpsertItem
	count := 0
	savedCount := 0
	droppedCount := 0
	lastFlushTime := time.Now()

	// flush applies every pending item, requeuing ones that fail (up to
	// maxAttempts) instead of discarding them - a transient DB error
	// shouldn't silently lose a freshly-grabbed banner/cert/software result.
	var recordGrabberFailure func(serviceUpsertItem, error, string)
	flush := func(flushCtx context.Context, reason string) {
		if len(pending) == 0 {
			return
		}
		for len(pending) > 0 {
			var retry []serviceUpsertItem
			failed := 0
			for _, item := range pending {
				if err := upsertService(flushCtx, dbPool, item); err != nil {
					failed++
					item.attempts++
					if item.attempts >= maxAttempts || flushCtx.Err() != nil {
						recordGrabberFailure(item, err, reason)
						slog.Error("Service update preserved in failure sink after repeated failures",
							"host_id", item.hostID, "port", item.port, "protocol", item.protocol,
							"attempts", item.attempts, "error", err)
						droppedCount++
						continue
					}
					retry = append(retry, item)
					continue
				}
				savedCount++
			}
			if failed == 0 {
				pending = nil
				break
			}
			pending = retry
			if len(pending) > 0 {
				timer := time.NewTimer(time.Duration(pending[0].attempts) * 100 * time.Millisecond)
				select {
				case <-timer.C:
				case <-flushCtx.Done():
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
		}
		slog.Info("Batch flush completed", "reason", reason, "total_saved", savedCount, "total_queued", count, "failures_recorded", droppedCount)
		lastFlushTime = time.Now()
	}

	recordGrabberFailure = func(item serviceUpsertItem, cause error, reason string) {
		ingestionFailed.Store(true)
		payload, _ := json.Marshal(map[string]interface{}{
			"banner": item.banner, "software": item.software, "version": item.version,
			"http_status_code": item.httpStatusCode, "http_body_raw": item.httpBodyRaw,
			"certificate": item.certificate, "metadata": json.RawMessage(item.metadataJSON),
			"write_generation": item.runGeneration, "reason": reason,
		})
		sinkCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := dbPool.Exec(sinkCtx, `INSERT INTO grabber_ingest_failures
			(host_id, port, protocol, payload, error_message, attempts)
			VALUES ($1, $2, $3, $4, $5, $6)`, item.hostID, item.port, item.protocol,
			payload, cause.Error(), item.attempts); err != nil {
			slog.Error("Failed to write grabber failure sink", "host_id", item.hostID, "port", item.port, "error", err)
		}
	}

	flushPending := func(reason string) {
		if ctx.Err() == nil {
			flush(ctx, reason)
			return
		}
		drainCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		flush(drainCtx, reason)
	}
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	shutdown := ctx.Done()

	for {
		select {
		case result, ok := <-resultChan:
			if !ok {
				flushPending("channel closed")
				slog.Info("Worker completed", "processed", count, "saved", savedCount, "dropped", droppedCount)
				return
			}

			// Log first few saves for verification
			if count < 3 {
				slog.Info("Queuing for database save", "service_id", result.serviceID, "host_id", result.hostID, "port", result.port, "protocol", result.protocol,
					"banner_len", len(result.banner), "software", result.software, "version", result.version,
					"cert_len", len(result.certificate), "http_body_len", len(result.httpBodyRaw))
			}

			// Convert metadata to JSONB
			var metadataJSON []byte
			if len(result.metadata) > 0 {
				var err error
				metadataJSON, err = json.Marshal(result.metadata)
				if err != nil {
					slog.Warn("Failed to marshal metadata", "error", err, "service_id", result.serviceID)
					metadataJSON = nil
				}
			}

			pending = append(pending, serviceUpsertItem{
				hostID: result.hostID, protocol: result.protocol, port: result.port,
				banner: result.banner, software: result.software, version: result.version,
				httpStatusCode: result.httpStatusCode, httpBodyRaw: result.httpBodyRaw,
				metadataJSON: metadataJSON, certificate: result.certificate,
				runGeneration: runGeneration,
			})
			count++

			// Check if we should flush: either batch is full OR enough time has passed
			shouldFlush := len(pending) >= batchSize
			timeSinceLastFlush := time.Since(lastFlushTime)
			if !shouldFlush && len(pending) > 0 && timeSinceLastFlush >= flushInterval {
				shouldFlush = true
				slog.Debug("Flushing batch due to time interval", "batch_size", len(pending), "time_since_last_flush", timeSinceLastFlush)
			}

			if shouldFlush {
				flushPending("size/interval")
			} else if count%50 == 0 {
				// Log progress every 50 items queued
				slog.Debug("Batch progress", "queued", count, "current_batch_size", len(pending), "batch_threshold", batchSize, "time_since_last_flush", timeSinceLastFlush)
			}
		case <-ticker.C:
			flushPending("interval")
		case <-shutdown:
			// Keep draining results until the producer closes the channel. This
			// prevents buffered results from being abandoned during shutdown.
			shutdown = nil
			flushPending("shutdown")
		}
	}
}
