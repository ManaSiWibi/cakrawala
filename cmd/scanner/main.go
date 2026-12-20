package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"log/slog"

	"github.com/cakrawala/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
)

func main() {
	var (
		days      = flag.Int("days", 3, "Number of days to look back for hosts")
		workers   = flag.Int("workers", 100, "Number of worker goroutines for ingesting results")
		ports     = flag.String("ports", "", "Ports to scan (e.g., '443', '80,443', '1-1000', '80,443,8080-8090'). Default: full port range")
		transport = flag.String("transport", "tcp", "Transport protocol to assume for results (tcp|udp)")
		hostIDs   = flag.String("host-ids", "", "Comma-separated list of host IDs to scan (empty = scan all)")
		rescan    = flag.Bool("rescan", false, "Rescan hosts that already have services for the specified ports (default: skip hosts that already have all requested ports)")
		tldFilter = flag.String("tld", "", "Filter hosts to those linked (via DNS A records) to domains with this TLD (e.g., 'go.id')")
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
	if *days < 0 {
		slog.Error("days must not be negative")
		os.Exit(2)
	}
	tr := strings.ToLower(strings.TrimSpace(*transport))
	if tr != "tcp" && tr != "udp" {
		slog.Error("Invalid transport; must be tcp or udp", "transport", *transport)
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

	// Parse host IDs if provided
	var hostIDFilter []int64
	if *hostIDs != "" {
		hostIDFilter, err = parseHostIDs(*hostIDs)
		if err != nil {
			slog.Error("Failed to parse host IDs", "error", err, "host_ids", *hostIDs)
			os.Exit(1)
		}
		slog.Info("Host ID filter specified", "count", len(hostIDFilter))
	}

	// Claim one write-generation token before snapshotting targets. Every
	// service write from this run is conditional on no newer token, so a
	// delayed older run can never overwrite a newer observation.
	runGeneration, err := dbPool.NextServiceWriteGeneration(ctx)
	if err != nil {
		slog.Error("Failed to allocate service write generation", "error", err)
		os.Exit(1)
	}
	slog.Info("Allocated service write generation", "generation", runGeneration)

	// Get targets from database
	startTime := time.Now()
	ipToHostID, err := getTargets(ctx, dbPool, *days, hostIDFilter, *rescan, *ports, *tldFilter, tr)
	if err != nil {
		slog.Error("Failed to get targets", "error", err)
		os.Exit(1)
	}

	if len(ipToHostID) == 0 {
		slog.Info("No targets found", "days", *days, "rescan", *rescan)
		if len(hostIDFilter) > 0 {
			slog.Info("Note: Host ID filter was applied", "host_ids", hostIDFilter)
		}
		return
	}

	slog.Info("Found targets", "count", len(ipToHostID), "query_time", time.Since(startTime))

	// Convert IP addresses to slice for Naabu
	hosts := make([]string, 0, len(ipToHostID))
	for ip := range ipToHostID {
		hosts = append(hosts, ip)
	}

	// Create channel for scan results
	resultChan := make(chan scanResult, *workers*10)
	var wg sync.WaitGroup

	// Create stats counter for progress tracking
	stats := &statsCounter{
		total:          int64(len(ipToHostID)),
		hostsProcessed: make(map[int64]bool),
	}
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Start ingestion workers
	slog.Info("Starting ingestion workers", "count", *workers)
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go ingestWorker(ctx, dbPool, resultChan, &wg, stats, runGeneration)
	}

	// Naabu reports each open port through both callbacks; queue it once.
	dedup := &scanDedup{seen: make(map[scanResult]struct{})}

	// Configure Naabu options
	options := &runner.Options{
		Host:     goflags.StringSlice(hosts),
		ScanType: "s", // prefer SYN; we'll fallback to CONNECT if needed
		Silent:   true,
		// OnReceive: Called immediately when results are received (works for SYN scans)
		// OnResult: Called when results are finalized (may be delayed/missing for SYN scans due to bug #1385)
		// See: https://github.com/projectdiscovery/naabu/issues/1385
		// We use OnReceive as primary callback since it's more reliable for SYN scans
		OnReceive: func(hr *result.HostResult) {
			// Always log when OnReceive is called to debug Naabu issue #1385
			slog.Debug("OnReceive callback fired", "ip", hr.IP, "host", hr.Host, "ports_count", len(hr.Ports), "ports", func() []int {
				ports := make([]int, 0, len(hr.Ports))
				for _, p := range hr.Ports {
					ports = append(ports, int(p.Port))
				}
				return ports
			}())

			// Use IP if Host is empty (OnReceive may provide IP directly)
			ipAddr := hr.Host
			if ipAddr == "" {
				ipAddr = hr.IP
			}
			if ipAddr == "" {
				slog.Warn("OnReceive: Both Host and IP are empty, skipping")
				return
			}

			hostID, ok := ipToHostID[ipAddr]
			if !ok {
				slog.Warn("OnReceive: IP not found in targets map", "ip", ipAddr, "note", "This IP was scanned but not in our target list")
				return
			}

			// Log first few results to confirm scan is working
			processed, _, _ := stats.getStats()
			if processed < 10 {
				slog.Info("Scan results received in OnReceive", "ip", ipAddr, "ports_found", len(hr.Ports), "total_processed", processed+1)
			}

			// Log if host has no ports (might indicate filtering or closed ports)
			if len(hr.Ports) == 0 {
				slog.Debug("OnReceive: Host scanned but no open ports found", "ip", ipAddr)
				return
			}

			// Send each port as a separate result
			// Use recover to handle panics if channel is closed during shutdown
			portsSent := 0
			for _, portObj := range hr.Ports {
				func() {
					defer func() {
						if r := recover(); r != nil {
							// Channel is closed - this is expected during shutdown
							slog.Warn("OnReceive: Channel closed, skipping result (expected during shutdown)", "ip", ipAddr, "port", portObj.Port, "panic", r)
						}
					}()
					res := scanResult{hostID: hostID, port: int(portObj.Port), proto: portObj.Protocol.String()}
					if !dedup.first(res) {
						return
					}
					// Backpressure is intentional: a confirmed open port must not be
					// discarded merely because database ingestion is briefly slower.
					select {
					case resultChan <- res:
						// Successfully sent
						portsSent++
					case <-scanCtx.Done():
						slog.Debug("OnReceive: scan cancelled before result could be queued", "ip", ipAddr, "port", portObj.Port)
					}
				}()
			}
			if portsSent > 0 {
				slog.Debug("OnReceive: Ports sent to channel", "ip", ipAddr, "ports_sent", portsSent, "total_ports", len(hr.Ports))
			}
		},
		OnResult: func(hr *result.HostResult) {
			// Always log when OnResult is called to debug Naabu issue #1385
			slog.Debug("OnResult callback fired", "ip", hr.Host, "ports_count", len(hr.Ports), "ports", func() []int {
				ports := make([]int, 0, len(hr.Ports))
				for _, p := range hr.Ports {
					ports = append(ports, int(p.Port))
				}
				return ports
			}())

			hostID, ok := ipToHostID[hr.Host]
			if !ok {
				slog.Warn("IP not found in targets map", "ip", hr.Host, "note", "This IP was scanned but not in our target list")
				return
			}

			// Log first few results to confirm scan is working
			processed, _, _ := stats.getStats()
			if processed < 10 {
				slog.Info("Scan results received in OnResult", "ip", hr.Host, "ports_found", len(hr.Ports), "total_processed", processed+1)
			}

			// Log if host has no ports (might indicate filtering or closed ports)
			if len(hr.Ports) == 0 {
				slog.Debug("Host scanned but no open ports found", "ip", hr.Host, "port_requested", func() string {
					if *ports != "" {
						return *ports
					}
					return "full"
				}())
				return
			}

			// Send each port as a separate result
			// Use recover to handle panics if channel is closed during shutdown
			portsSent := 0
			for _, portObj := range hr.Ports {
				func() {
					defer func() {
						if r := recover(); r != nil {
							// Channel is closed - this is expected during shutdown
							slog.Warn("Channel closed, skipping result (expected during shutdown)", "ip", hr.Host, "port", portObj.Port, "panic", r)
						}
					}()
					res := scanResult{hostID: hostID, port: int(portObj.Port), proto: portObj.Protocol.String()}
					if !dedup.first(res) {
						return
					}
					// Apply lossless backpressure until the scan is cancelled.
					select {
					case resultChan <- res:
						// Successfully sent
						portsSent++
					case <-scanCtx.Done():
						slog.Debug("Scan cancelled before result could be queued", "ip", hr.Host, "port", portObj.Port)
					}
				}()
			}
			if portsSent > 0 {
				slog.Debug("Ports sent to channel", "ip", hr.Host, "ports_sent", portsSent, "total_ports", len(hr.Ports))
			}
		},
	}

	// Set ports: default to full range when not specified
	if *ports != "" {
		options.Ports = *ports
	} else {
		options.TopPorts = "full"
	}

	// Check if running as root (required for SYN scan)
	if options.ScanType == runner.SynScan {
		if os.Geteuid() != 0 {
			slog.Warn("SYN scan selected but not running as root - scan may fail or be ineffective",
				"hint", "Run with sudo or use CONNECT scan (will auto-fallback if SYN fails)")
		} else {
			slog.Info("Running as root - SYN scan should work")
		}
	}

	// Create and run Naabu
	slog.Info("Starting Naabu scan", "targets", len(hosts), "ports", func() string {
		if *ports != "" {
			return *ports
		}
		return "full"
	}(), "scan_type", options.ScanType)
	naabuRunner, err := runner.NewRunner(options)
	if err != nil {
		// Fallback to CONNECT scan if SYN init fails
		slog.Warn("SYN init failed, falling back to CONNECT scan", "error", err, "hint", "SYN scan may require root privileges")
		options.ScanType = runner.ConnectScan
		slog.Info("Retrying Naabu with CONNECT scan")
		naabuRunner, err = runner.NewRunner(options)
		if err != nil {
			slog.Error("Failed to create Naabu runner (CONNECT)", "error", err)
			os.Exit(1)
		}
	}
	// Track if we've manually closed the runner to avoid double-close in defer
	var runnerClosed int32
	defer func() {
		// Only close if we haven't already closed it manually
		if atomic.LoadInt32(&runnerClosed) == 0 {
			func() {
				defer func() {
					if r := recover(); r != nil {
						slog.Debug("Panic during deferred Naabu close (ignored)", "panic", r)
					}
				}()
				naabuRunner.Close()
			}()
		}
	}()

	// Setup signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	// Run scan in goroutine so we can handle interrupts
	// Add panic recovery to handle Naabu internal panics gracefully
	scanDone := make(chan error, 1)
	var isCancelled int32 // Track if we're shutting down (atomic)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				// Recover from Naabu panics (can happen during shutdown)
				// Check if context was cancelled or if we're in shutdown
				if atomic.LoadInt32(&isCancelled) == 1 || scanCtx.Err() == context.Canceled {
					// If context was cancelled, treat panic as graceful shutdown
					slog.Debug("Naabu panic during shutdown (ignored)", "panic", r)
					select {
					case scanDone <- nil:
					default:
						// Channel already has a value, ignore
					}
				} else {
					// Unexpected panic during normal operation
					slog.Error("Naabu panic", "panic", r)
					select {
					case scanDone <- fmt.Errorf("naabu panic: %v", r):
					default:
						// Channel already has a value, ignore
					}
				}
			}
		}()
		slog.Info("Starting Naabu RunEnumeration", "scan_type", options.ScanType, "targets", len(hosts), "note", "This may take a while for large target lists")
		enumStartTime := time.Now()
		err := naabuRunner.RunEnumeration(scanCtx)
		enumDuration := time.Since(enumStartTime)
		slog.Info("Naabu RunEnumeration finished", "duration", enumDuration, "error", err != nil)
		if err != nil {
			// Check if context was cancelled (graceful shutdown)
			if scanCtx.Err() == context.Canceled {
				slog.Debug("Naabu scan cancelled (graceful shutdown)")
				scanDone <- nil // Treat cancellation as successful completion
				return
			}
			slog.Error("Naabu RunEnumeration failed", "error", err, "scan_type", options.ScanType)
			// Fallback at run-time too if raw SYN not permitted
			if options.ScanType == runner.SynScan {
				slog.Warn("SYN run failed, retrying with CONNECT", "error", err)
				// Close old runner (mark as closed to prevent defer issues)
				atomic.StoreInt32(&runnerClosed, 1)
				func() {
					defer func() {
						if r := recover(); r != nil {
							slog.Debug("Panic during old runner close (ignored)", "panic", r)
						}
					}()
					naabuRunner.Close()
				}()
				options.ScanType = runner.ConnectScan
				// Reset flag since we're creating a new runner
				atomic.StoreInt32(&runnerClosed, 0)
				naabuRunner, err = runner.NewRunner(options)
				if err != nil {
					scanDone <- fmt.Errorf("failed to create Naabu runner (CONNECT): %w", err)
					return
				}
				if err := naabuRunner.RunEnumeration(scanCtx); err != nil {
					if scanCtx.Err() == context.Canceled {
						scanDone <- nil
						return
					}
					scanDone <- fmt.Errorf("naabu scan failed (CONNECT): %w", err)
					return
				}
			} else {
				scanDone <- fmt.Errorf("naabu scan failed: %w", err)
				return
			}
		}
		// Scan completed successfully - enumDuration already calculated above
		slog.Info("Naabu RunEnumeration completed", "scan_type", options.ScanType, "duration", enumDuration)

		// Workaround for Naabu issue #1385: SYN scan results may be delayed
		// Wait a short time for any pending results to arrive via OnResult callback
		// See: https://github.com/projectdiscovery/naabu/issues/1385
		if options.ScanType == runner.SynScan {
			slog.Debug("Waiting for delayed SYN scan results (workaround for Naabu issue #1385)")
			time.Sleep(2 * time.Second) // Give time for delayed results to arrive
			// Check stats after delay
			processedAfterDelay, _, _ := stats.getStats()
			hostsProcessedAfterDelay := stats.getHostsProcessedCount()
			if processedAfterDelay > 0 {
				slog.Info("Received delayed SYN scan results", "ports_processed", processedAfterDelay, "ips_with_ports", hostsProcessedAfterDelay)
			}
		}

		// Check if scan completed but found nothing - this could indicate issues
		processed, _, _ := stats.getStats()
		hostsProcessed := stats.getHostsProcessedCount()
		totalTargets := len(hosts)

		// Check if all targets were processed
		if hostsProcessed > 0 && totalTargets > 0 {
			completionPercentage := float64(hostsProcessed) / float64(totalTargets) * 100
			if completionPercentage < 50.0 && totalTargets > 100 {
				// Less than 50% completion for large target lists - likely an issue
				slog.Warn("Scan completed but only processed subset of targets",
					"targets_total", totalTargets,
					"ips_with_ports", hostsProcessed,
					"completion", fmt.Sprintf("%.2f%%", completionPercentage),
					"possible_causes", []string{
						"Naabu may have hit internal limits or timeouts",
						"Network connectivity issues preventing full scan",
						"Naabu may have skipped unreachable targets",
						"Rate limiting or resource constraints",
					},
					"note", "Naabu only reports IPs with open ports - IPs with all ports closed/filtered are not reported")
			} else if completionPercentage < 90.0 && totalTargets > 1000 {
				// Less than 90% completion for very large lists - might be normal but worth noting
				slog.Info("Scan completed with partial coverage",
					"targets_total", totalTargets,
					"ips_with_ports", hostsProcessed,
					"completion", fmt.Sprintf("%.2f%%", completionPercentage),
					"note", "Many targets may have all ports closed/filtered (not reported by Naabu)")
			}
		}

		if processed == 0 && hostsProcessed == 0 && len(hosts) > 0 {
			// Scan completed but no results - provide diagnostics
			slog.Warn("Scan completed with zero results - possible issues detected",
				"targets_scanned", len(hosts),
				"scan_duration", enumDuration,
				"scan_type", options.ScanType)

			// Provide specific diagnostics based on scan type and duration
			if enumDuration < 10*time.Second && len(hosts) > 100 {
				slog.Warn("Scan completed too quickly - possible issues:",
					"1", "Naabu may have failed to scan all targets",
					"2", "Network connectivity problems",
					"3", "Firewall blocking all scan traffic")
			} else if enumDuration > 5*time.Minute && len(hosts) > 1000 {
				slog.Warn("Scan took long time with no results - possible causes:",
					"1", "All requested ports are closed/filtered on all targets",
					"2", "Firewall is blocking scan traffic (SYN/ACK packets filtered)",
					"3", "Targets are unreachable or down",
					"4", "Network routing issues preventing connections")
			} else {
				slog.Warn("No open ports found - possible reasons:",
					"1", "All targets have port closed/filtered",
					"2", "Firewall blocking scan traffic",
					"3", "Targets unreachable",
					"4", "Network connectivity issues")
			}

			// Provide troubleshooting suggestions
			slog.Info("Troubleshooting suggestions:",
				"1", "Test with smaller target set: --host-ids=1,2,3 --ports 443",
				"2", "Try CONNECT scan instead of SYN (doesn't require root): manually set scan_type",
				"3", "Check network connectivity to targets",
				"4", "Verify firewall rules allow scan traffic",
				"5", "Test with known open port (e.g., common web server)")
		}

		scanDone <- nil
	}()

	scanStartTime := time.Now()
	slog.Info("Naabu scan started", "targets", len(hosts), "ports", func() string {
		if *ports != "" {
			return *ports
		}
		return "full"
	}(), "scan_type", options.ScanType, "workers", *workers)

	// Track last progress time to detect if scan is stuck
	lastProgressTime := scanStartTime
	lastProcessedCount := int64(0)

	// Start periodic stats logging goroutine
	statsLogDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				// Log stats periodically
				processed, saved, errors := stats.getStats()
				total := stats.getTotal()
				hostsProcessed := stats.getHostsProcessedCount()
				var completionPercentage float64
				var hostsCompletionPercentage float64
				if total > 0 {
					completionPercentage = float64(processed) / float64(total) * 100
					hostsCompletionPercentage = float64(hostsProcessed) / float64(total) * 100
				}

				// Check if scan appears stuck (no progress in last 30 seconds)
				now := time.Now()
				scanDuration := now.Sub(scanStartTime)

				// Determine diagnostic message based on situation
				var diagnosticMsg string
				var diagnosticIssues []string

				if processed == lastProcessedCount && processed == 0 && scanDuration > 30*time.Second {
					// Provide specific warnings based on duration
					if scanDuration > 2*time.Minute {
						diagnosticMsg = "Scan running for extended time with zero results"
						diagnosticIssues = []string{
							"All ports may be closed/filtered on all targets",
							"Firewall may be blocking scan traffic",
							"Targets may be unreachable",
						}
					} else {
						diagnosticMsg = "Scan running but no open ports found yet"
						diagnosticIssues = []string{
							"Naabu is scanning - OnResult only called when open ports are found",
							"If all ports are closed/filtered, no results will appear",
						}
					}
				} else if processed > lastProcessedCount {
					// Progress detected, update last progress time
					lastProgressTime = now
					lastProcessedCount = processed
				} else if processed == lastProcessedCount && processed > 0 && now.Sub(lastProgressTime) > 60*time.Second {
					// Had progress before but now stuck for 60 seconds
					diagnosticMsg = "Scan progress stalled"
					diagnosticIssues = []string{
						fmt.Sprintf("No new results in last 60 seconds (last had %d ports)", lastProcessedCount),
					}
				}

				// Note: We cannot accurately track IPs with closed/filtered ports because:
				// - Naabu's OnResult callback only fires when open ports are found
				// - We have no way to know which IPs have been scanned but have no open ports
				// - We have no way to know which IPs haven't been scanned yet
				// Therefore, we only show what we know: IPs that have open ports found

				// Build progress log with diagnostics
				// Note: targets_total is the total number of hosts to scan (fixed at startup)
				// It doesn't reduce because we scan all hosts regardless of whether they already have services
				// This allows finding new ports on existing hosts and updating last_seen timestamps
				ipsRemaining := total - hostsProcessed
				logArgs := []interface{}{
					"targets_total", total, // Total hosts to scan (fixed)
					"ips_with_ports", hostsProcessed, // IPs that have been processed and found to have open ports
					"ips_remaining", ipsRemaining, // IPs not yet processed
					"ips_completion", fmt.Sprintf("%.2f%%", hostsCompletionPercentage),
					"ports_processed", processed,
					"ports_completion", fmt.Sprintf("%.2f%%", completionPercentage),
					"ports_saved", saved,
					"errors", errors,
				}

				// Only show estimated closed/filtered count if:
				// 1. Scan has been running for a significant time (5+ minutes for large scans)
				// 2. We have some progress (at least one IP processed) OR scan has been running very long
				// 3. This gives us confidence that Naabu has actually scanned many targets
				ipsWithClosedPorts := int64(0)
				minDurationForEstimate := 5 * time.Minute
				if total > 1000 {
					minDurationForEstimate = 10 * time.Minute // Longer for very large scans
				}

				if total > 0 && scanDuration > minDurationForEstimate {
					// Only estimate if we have evidence scanning has progressed
					// If we have some results, we know scanning is working
					// If we have no results but scan has been running very long, we can estimate
					if hostsProcessed > 0 || scanDuration > 15*time.Minute {
						// Conservative estimate: assume at least some targets have been scanned
						// We can't know exact count, so we only show this as a rough estimate
						// and only after significant scan time
						if hostsProcessed < total {
							ipsWithClosedPorts = total - hostsProcessed
							logArgs = append(logArgs, "ips_closed_filtered_est", ipsWithClosedPorts)
							logArgs = append(logArgs, "note", "Estimated after long scan duration - Naabu only reports open ports, so this is inferred")
						}
					}
				}

				// Add diagnostic information if available
				if diagnosticMsg != "" {
					logArgs = append(logArgs, "diagnostic", diagnosticMsg)
					for i, issue := range diagnosticIssues {
						logArgs = append(logArgs, fmt.Sprintf("issue_%d", i+1), issue)
					}
					slog.Warn("Scan progress", logArgs...)
				} else {
					slog.Info("Scan progress", logArgs...)
				}
			case <-statsLogDone:
				return
			}
		}
	}()

	// Wait for scan completion or interrupt signal
	select {
	case err := <-scanDone:
		if err != nil {
			slog.Error("Scan failed", "error", err)
			// Still close channel to flush any partial results
			close(resultChan)
			slog.Info("Flushing partial results before exit...")
			wg.Wait()
			// Show final stats even on error
			duration := time.Since(scanStartTime)
			processed, saved, errors := stats.getStats()
			hostsProcessed := stats.getHostsProcessedCount()
			total := stats.getTotal()
			var hostsCompletionPercentage float64
			if total > 0 {
				hostsCompletionPercentage = float64(hostsProcessed) / float64(total) * 100
			}
			slog.Info("Scanner error - final stats",
				"duration", duration,
				"targets_total", total,
				"ips_with_ports", hostsProcessed,
				"ips_completion", fmt.Sprintf("%.2f%%", hostsCompletionPercentage),
				"ports_processed", processed,
				"ports_saved", saved,
				"errors", errors)
			os.Exit(1)
		}
		slog.Info("Naabu scan completed successfully")
		// Note: Detailed diagnostics for zero results are already logged in the scan goroutine
		// Just log summary here
		processed, saved, _ := stats.getStats()
		hostsProcessed := stats.getHostsProcessedCount()
		if processed == 0 && hostsProcessed == 0 {
			slog.Warn("Scan completed with zero results - see earlier diagnostics for possible causes",
				"targets_total", stats.getTotal(),
				"scan_type", options.ScanType)
		} else {
			slog.Info("Scan produced results",
				"ips_with_ports", hostsProcessed,
				"ports_processed", processed,
				"ports_saved", saved)
		}
	case sig := <-sigChan:
		// Stop periodic stats logging
		close(statsLogDone)
		slog.Info("Received interrupt signal, shutting down gracefully...", "signal", sig)
		// Mark as cancelled for panic recovery (before canceling context)
		atomic.StoreInt32(&isCancelled, 1)
		// Cancel scan context to stop Naabu (this signals Naabu to stop)
		cancel()
		// Wait for scan goroutine to finish first (with timeout)
		// This allows Naabu to clean up its internal goroutines
		select {
		case err := <-scanDone:
			// Scan goroutine finished, safe to close runner
			if err != nil {
				slog.Debug("Scan goroutine finished with error (expected during shutdown)", "error", err)
			} else {
				slog.Debug("Scan goroutine finished, closing runner")
			}
		case <-time.After(5 * time.Second):
			// Timeout after 5 seconds - force close
			slog.Warn("Timeout waiting for scan goroutine, forcing close")
		}
		// Now close Naabu runner (after goroutine has finished or timed out)
		// Mark as closed to prevent defer from closing again
		atomic.StoreInt32(&runnerClosed, 1)
		// Use defer-like pattern with panic recovery for Close()
		func() {
			defer func() {
				if r := recover(); r != nil {
					slog.Debug("Panic during Naabu close (ignored)", "panic", r)
				}
			}()
			naabuRunner.Close()
		}()
		// Give Naabu a moment to clean up internal resources
		time.Sleep(100 * time.Millisecond)
		// Close channel to trigger final batch flush in workers
		slog.Info("Closing result channel to trigger final batch flush in workers...")
		close(resultChan)
		slog.Info("Waiting for workers to flush remaining batches...")
		wg.Wait()
		slog.Info("Graceful shutdown complete - all processed results saved")

		// Log final stats after workers have flushed
		processed, saved, errors := stats.getStats()
		hostsProcessed := stats.getHostsProcessedCount()
		slog.Info("Final stats after shutdown", "ports_processed", processed, "ports_saved", saved, "errors", errors, "ips_with_ports", hostsProcessed)

		// Show final stats
		duration := time.Since(scanStartTime)
		// Re-read stats for final output (they may have changed after workers flushed)
		processed, saved, errors = stats.getStats()
		hostsProcessed = stats.getHostsProcessedCount()
		total := stats.getTotal()
		var completionPercentage float64
		var hostsCompletionPercentage float64
		if total > 0 {
			completionPercentage = float64(processed) / float64(total) * 100
			hostsCompletionPercentage = float64(hostsProcessed) / float64(total) * 100
		}
		slog.Info("Scanner interrupted - final stats",
			"duration", duration,
			"targets_total", total,
			"ips_with_ports", hostsProcessed,
			"ips_completion", fmt.Sprintf("%.2f%%", hostsCompletionPercentage),
			"ports_processed", processed,
			"ports_completion", fmt.Sprintf("%.2f%%", completionPercentage),
			"ports_saved", saved,
			"errors", errors)
		return
	}

	// Stop periodic stats logging
	close(statsLogDone)
	// Close result channel and wait for workers to finish
	close(resultChan)
	slog.Info("Waiting for ingestion workers to complete...")
	wg.Wait()
	_, _, ingestErrors := stats.getStats()
	if ingestErrors > 0 {
		slog.Error("Scanner ingestion was incomplete; skipping closed-service reconciliation", "failed_results", ingestErrors)
		os.Exit(1)
	}
	if err := reconcileClosedServices(ctx, dbPool, ipToHostID, *ports, tr, runGeneration); err != nil {
		slog.Error("Failed to reconcile closed services", "error", err)
		os.Exit(1)
	}

	// Show final stats
	duration := time.Since(scanStartTime)
	processed, saved, errors := stats.getStats()
	hostsProcessed := stats.getHostsProcessedCount()
	total := stats.getTotal()
	var hostsCompletionPercentage float64
	if total > 0 {
		hostsCompletionPercentage = float64(hostsProcessed) / float64(total) * 100
	}
	slog.Info("Scanner completed successfully",
		"duration", duration,
		"targets_total", total,
		"ips_with_ports", hostsProcessed,
		"ips_completion", fmt.Sprintf("%.2f%%", hostsCompletionPercentage),
		"ports_processed", processed,
		"ports_saved", saved,
		"errors", errors)
}

func getTargets(ctx context.Context, dbPool *db.Pool, days int, hostIDFilter []int64, rescan bool, ports, tld, transport string) (map[string]int64, error) {
	// Build query with filters
	query := `SELECT h.host_id, host(h.ip_address)
		 FROM hosts h
		 WHERE h.last_seen > (NOW() - $1::interval)`

	args := []interface{}{fmt.Sprintf("%d days", days)}
	argIndex := 2

	// Filter by host IDs if provided
	if len(hostIDFilter) > 0 {
		query += fmt.Sprintf(` AND h.host_id = ANY($%d::bigint[])`, argIndex)
		args = append(args, hostIDFilter)
		argIndex++
	}

	// Filter by TLD via dns_records -> subdomains -> base_domains
	if tld != "" {
		query += fmt.Sprintf(` AND EXISTS (
			SELECT 1
			FROM dns_records dr
			JOIN subdomains s ON s.subdomain_id = dr.subdomain_id
			JOIN base_domains bd ON bd.base_domain_id = s.base_domain_id
			WHERE dr.host_id = h.host_id
			  AND dr.inactive_at IS NULL
			  AND dr.record_type IN ('A', 'AAAA')
			  AND bd.tld = $%d
		)`, argIndex)
		args = append(args, tld)
		argIndex++
	}

	// If rescan is false and ports are specified, exclude hosts that already have services for those ports
	// This prevents rescanning hosts that have already been scanned for the specified ports
	if !rescan && ports != "" {
		// Parse ports to get list of port numbers
		portList, err := parsePorts(ports)
		if err != nil {
			return nil, fmt.Errorf("failed to parse ports: %w", err)
		}
		if len(portList) > 0 {
			protocolPredicate := `s.protocol <> 'udp'`
			if transport == "udp" {
				protocolPredicate = `s.protocol = 'udp'`
			}
			// Exclude hosts that already have services for ALL the specified ports
			// We use NOT EXISTS to skip hosts where all requested ports already exist
			// This allows scanning hosts that have some but not all of the requested ports
			query += fmt.Sprintf(` AND NOT EXISTS (
				SELECT 1 
				FROM services s 
				WHERE s.host_id = h.host_id 
				AND s.port = ANY($%d::int[])
				AND s.inactive_at IS NULL
				AND %s
				GROUP BY s.host_id
				HAVING COUNT(DISTINCT s.port) = $%d
			)`, argIndex, protocolPredicate, argIndex+1)
			args = append(args, portList, len(portList))
			argIndex += 2
		}
	}

	query += ` ORDER BY h.last_seen DESC`

	rows, err := dbPool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ipToHostID := make(map[string]int64)
	for rows.Next() {
		var hostID int64
		var ipAddress string
		if err := rows.Scan(&hostID, &ipAddress); err != nil {
			return nil, err
		}
		ipToHostID[ipAddress] = hostID
	}

	return ipToHostID, rows.Err()
}

// reconcileClosedServices runs only after Naabu and every ingestion worker
// completed successfully. Rows in the scanned scope that were not refreshed
// by this generation are no longer part of the current service projection.
func reconcileClosedServices(ctx context.Context, dbPool *db.Pool, targets map[string]int64, ports, transport string, generation int64) error {
	hostIDs := make([]int64, 0, len(targets))
	for _, hostID := range targets {
		hostIDs = append(hostIDs, hostID)
	}
	if len(hostIDs) == 0 {
		return nil
	}
	args := []interface{}{hostIDs, generation}
	query := `UPDATE services SET inactive_at = NOW()
		WHERE host_id = ANY($1::bigint[]) AND inactive_at IS NULL
		  AND write_generation < $2`
	if transport == "udp" {
		query += ` AND protocol = 'udp'`
	} else {
		query += ` AND protocol <> 'udp'`
	}
	if ports != "" {
		portList, err := parsePorts(ports)
		if err != nil || len(portList) == 0 {
			return fmt.Errorf("invalid reconciliation port scope %q", ports)
		}
		query += ` AND port = ANY($3::int[])`
		args = append(args, portList)
	}
	if err := dbPool.Exec(ctx, query, args...); err != nil {
		return fmt.Errorf("mark absent services inactive: %w", err)
	}
	return nil
}

// parseHostIDs parses a comma-separated string of host IDs into a slice of int64
func parseHostIDs(hostIDsStr string) ([]int64, error) {
	if hostIDsStr == "" {
		return nil, nil
	}

	parts := strings.Split(hostIDsStr, ",")
	hostIDs := make([]int64, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		hostID, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid host ID '%s': %w", part, err)
		}
		hostIDs = append(hostIDs, hostID)
	}

	return hostIDs, nil
}

// parsePorts parses a port specification string and returns a list of port numbers
// Supports formats: "443", "80,443", "1-1000", "80,443,8080-8090"
func parsePorts(portsStr string) ([]int, error) {
	if portsStr == "" {
		return nil, nil
	}

	portSet := make(map[int]bool)
	parts := strings.Split(portsStr, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// Check if it's a range (e.g., "1-1000")
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range start: %s", rangeParts[0])
			}
			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range end: %s", rangeParts[1])
			}
			if start > end {
				return nil, fmt.Errorf("invalid port range: start (%d) > end (%d)", start, end)
			}
			for p := start; p <= end; p++ {
				if p >= 1 && p <= 65535 {
					portSet[p] = true
				}
			}
		} else {
			// Single port
			port, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			if port >= 1 && port <= 65535 {
				portSet[port] = true
			}
		}
	}

	// Convert set to sorted slice
	ports := make([]int, 0, len(portSet))
	for p := range portSet {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	return ports, nil
}

// scanResult carries one discovered host/port observation.
type scanResult struct {
	hostID int64
	port   int
	proto  string
}

// scanDedup drops repeat observations of the same host/port/protocol. Naabu
// delivers every open port twice (OnReceive when the response arrives, OnResult
// when the host is finalized); queuing both made concurrent batches upsert the
// same rows, which deadlocked on the per-service advisory lock.
type scanDedup struct {
	mu   sync.Mutex
	seen map[scanResult]struct{}
}

// first reports whether r has not been seen before, and records it.
func (d *scanDedup) first(r scanResult) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, dup := d.seen[r]; dup {
		return false
	}
	d.seen[r] = struct{}{}
	return true
}

// scanBatchItem keeps the original result alongside its retry count so every
// statement can be accounted for independently of the other statements in a
// pgx batch.
type scanBatchItem struct {
	result        scanResult
	attempts      int
	runGeneration int64
	lastErr       error
}

const (
	scannerBatchSize        = 100
	scannerMaxBatchAttempts = 4
	scannerRetryBaseDelay   = 100 * time.Millisecond
	scannerRetryMaxDelay    = 2 * time.Second
)

// scannerServiceUpsertSQL acquires the same per-host/port transaction lock as
// grabber before writing. Keeping lock acquisition and the write in one SQL
// statement makes each scanner batch item safe when pgx runs statements with
// separate implicit transactions. The WHERE NOT EXISTS guard makes a write
// from an older run a no-op when a newer generation already owns the
// (host_id, port) row; a zero RowsAffected result is a stale write, not an
// error.
const scannerServiceUpsertSQL = `WITH locked AS (
	SELECT pg_advisory_xact_lock($1)
), updated AS (
	UPDATE services existing
	SET last_seen = NOW(), write_generation = $5, inactive_at = NULL
	FROM locked
	WHERE existing.host_id = $2 AND existing.port = $3
	  AND existing.write_generation <= $5
	  AND NOT EXISTS (
		SELECT 1 FROM services newer
		WHERE newer.host_id = $2 AND newer.port = $3
		  AND newer.write_generation > $5
	  )
	RETURNING existing.service_id
)
INSERT INTO services (host_id, port, protocol, last_seen, write_generation, inactive_at)
	SELECT $2, $3, $4, NOW(), $5, NULL
	FROM locked
	WHERE NOT EXISTS (SELECT 1 FROM updated)
	  AND NOT EXISTS (SELECT 1 FROM services existing WHERE existing.host_id = $2 AND existing.port = $3)
	  AND NOT EXISTS (
		SELECT 1 FROM services newer
		WHERE newer.host_id = $2 AND newer.port = $3
		  AND newer.write_generation > $5
	)
	ON CONFLICT (host_id, port, protocol) DO UPDATE SET
		last_seen = NOW(),
		write_generation = EXCLUDED.write_generation,
		inactive_at = NULL
	WHERE services.write_generation <= EXCLUDED.write_generation`

func ingestWorker(ctx context.Context, dbPool *db.Pool, resultChan <-chan scanResult, wg *sync.WaitGroup, stats *statsCounter, runGeneration int64) {
	defer wg.Done()

	pending := make([]scanBatchItem, 0, scannerBatchSize)
	count := 0
	savedCount := 0

	flush := func(reason string) {
		if len(pending) == 0 {
			return
		}
		saved, terminalFailures := persistScanBatch(ctx, dbPool, pending, stats, reason)
		savedCount += saved
		if terminalFailures > 0 {
			slog.Error("Scanner batch items failed after retries", "reason", reason, "failed", terminalFailures)
		}
		pending = pending[:0]
	}

	for result := range resultChan {
		if count < 10 {
			slog.Debug("Worker received result", "host_id", result.hostID, "port", result.port, "proto", result.proto, "worker_count", count+1)
		}
		pending = append(pending, scanBatchItem{result: result, runGeneration: runGeneration})
		count++
		stats.incProcessed()
		stats.markHostProcessed(result.hostID)

		if len(pending) >= scannerBatchSize {
			slog.Info("Sending batch to database", "batch_size", len(pending), "worker_processed", count)
			flush("size")
		}
	}

	if len(pending) > 0 {
		slog.Info("Flushing final batch to database", "batch_size", len(pending), "worker_processed", count)
		flush("channel closed")
	}

	slog.Info("Worker completed", "processed", count, "saved", savedCount)
}

// classifyScanBatchResult maps one database result to one original item. It
// deliberately does not stop at the first error: every failed item must be
// retried or reported.
func classifyScanBatchResult(items []scanBatchItem, statementErrors []error) (saved, failed []scanBatchItem) {
	saved = make([]scanBatchItem, 0, len(items))
	failed = make([]scanBatchItem, 0, len(items))
	for i, item := range items {
		if i < len(statementErrors) && statementErrors[i] == nil {
			saved = append(saved, item)
		} else {
			failed = append(failed, item)
		}
	}
	if len(statementErrors) == len(items) {
		for i := range failed {
			failed[i].lastErr = statementErrors[indexOfItem(items, failed[i])]
		}
	}
	return saved, failed
}

func indexOfItem(items []scanBatchItem, want scanBatchItem) int {
	for i, item := range items {
		if item.result == want.result {
			return i
		}
	}
	return -1
}

// sendBatchResults consumes every result slot even after an individual
// statement fails. A Close error makes otherwise-successful statements
// uncertain, so they are conservatively retried instead of counted as saved.
func sendBatchResults(ctx context.Context, dbPool *db.Pool, batch *pgx.Batch) []error {
	results := make([]error, batch.Len())
	br := dbPool.SendBatch(ctx, batch)
	for i := 0; i < batch.Len(); i++ {
		_, err := br.Exec()
		results[i] = err
		if err != nil {
			slog.Error("Database batch exec error", "index", i, "error", err, "batch_size", batch.Len())
		}
	}
	if err := br.Close(); err != nil {
		slog.Error("Database batch close error", "error", err, "batch_size", batch.Len())
		for i := range results {
			if results[i] == nil {
				results[i] = fmt.Errorf("batch close failed: %w", err)
			}
		}
	}
	return results
}

// sendBatch remains a small compatibility helper for callers that only need a
// coarse error. Ingestion uses sendBatchResults so it can retain statement
// boundaries and retry only failed items.
func sendBatch(ctx context.Context, dbPool *db.Pool, batch *pgx.Batch) error {
	results := sendBatchResults(ctx, dbPool, batch)
	for i, err := range results {
		if err != nil {
			return fmt.Errorf("batch exec failed at index %d: %w", i, err)
		}
	}
	return nil
}

func scannerRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := scannerRetryBaseDelay
	for i := 1; i < attempt && delay < scannerRetryMaxDelay; i++ {
		delay *= 2
	}
	if delay > scannerRetryMaxDelay {
		return scannerRetryMaxDelay
	}
	return delay
}

func waitScannerRetry(ctx context.Context, attempt int) error {
	timer := time.NewTimer(scannerRetryDelay(attempt))
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// recordScannerFailure durably records an item that exhausted its bounded
// retries so operators can replay or reconcile it. A sink write failure is
// logged but never blocks the scan; the item has already been dropped by the
// retry policy.
func recordScannerFailure(ctx context.Context, dbPool *db.Pool, item scanBatchItem, reason string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	msg := "unknown database error"
	if item.lastErr != nil {
		msg = item.lastErr.Error()
	}
	if err := dbPool.Exec(ctx,
		`INSERT INTO scanner_ingest_failures (host_id, port, protocol, reason, error_message, attempts)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		item.result.hostID, item.result.port, item.result.proto, reason, msg, item.attempts,
	); err != nil {
		slog.Error("Failed to record scanner failure", "host_id", item.result.hostID, "port", item.result.port, "error", err)
	}
}

// persistScanBatch retries failed statements independently with bounded,
// context-aware backoff. The saved count is incremented only for statements
// whose Exec (and batch Close) succeeded.
func persistScanBatch(ctx context.Context, dbPool *db.Pool, items []scanBatchItem, stats *statsCounter, reason string) (saved, terminalFailures int) {
	pending := append([]scanBatchItem(nil), items...)
	for len(pending) > 0 {
		batch := &pgx.Batch{}
		for _, item := range pending {
			batch.Queue(scannerServiceUpsertSQL,
				db.ServiceLockID(item.result.hostID, item.result.port),
				item.result.hostID, item.result.port, item.result.proto, item.runGeneration)
		}

		statementErrors := sendBatchResults(ctx, dbPool, batch)
		succeeded, failed := classifyScanBatchResult(pending, statementErrors)
		if len(succeeded) > 0 {
			saved += len(succeeded)
			stats.addSaved(int64(len(succeeded)))
		}
		if len(failed) == 0 {
			slog.Info("Batch saved successfully", "batch_size", len(succeeded), "total_saved", saved, "reason", reason)
			break
		}

		next := make([]scanBatchItem, 0, len(failed))
		for _, item := range failed {
			item.attempts++
			if item.attempts >= scannerMaxBatchAttempts || ctx.Err() != nil {
				terminalFailures++
				recordScannerFailure(ctx, dbPool, item, reason)
				slog.Error("Scanner statement failed permanently", "host_id", item.result.hostID, "port", item.result.port, "protocol", item.result.proto, "attempts", item.attempts, "reason", reason)
				continue
			}
			next = append(next, item)
		}
		if len(next) == 0 {
			break
		}
		if err := waitScannerRetry(ctx, next[0].attempts); err != nil {
			terminalFailures += len(next)
			stats.incErrors(int64(len(next)))
			return saved, terminalFailures
		}
		pending = next
	}
	if terminalFailures > 0 {
		stats.incErrors(int64(terminalFailures))
	}
	return saved, terminalFailures
}

// statsCounter tracks scanning progress and statistics
type statsCounter struct {
	mu             sync.Mutex
	processed      int64          // Total ports processed
	saved          int64          // Total ports saved to database
	errors         int64          // Total errors encountered
	total          int64          // Total targets to scan
	hostsProcessed map[int64]bool // Track unique hosts that have been processed
	lastLog        time.Time
}

func (s *statsCounter) incProcessed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.processed++
	s.maybeLog()
}

// markHostProcessed marks a host as processed (thread-safe)
func (s *statsCounter) markHostProcessed(hostID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hostsProcessed[hostID] {
		s.hostsProcessed[hostID] = true
	}
}

// getHostsProcessedCount returns the number of unique hosts processed (thread-safe)
func (s *statsCounter) getHostsProcessedCount() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(len(s.hostsProcessed))
}

func (s *statsCounter) addProcessed(count int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.processed += count
}

func (s *statsCounter) addSaved(count int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved += count
}

func (s *statsCounter) incErrors(count int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errors += count
}

func (s *statsCounter) maybeLog() {
	now := time.Now()
	// Log progress every 5 seconds (more frequent updates)
	if now.Sub(s.lastLog) < 5*time.Second {
		return
	}
	s.lastLog = now

	var completionPercentage float64
	if s.total > 0 {
		completionPercentage = float64(s.processed) / float64(s.total) * 100
	}
	// Format stats similar to final stats output
	slog.Info("Scan progress",
		"targets_total", s.total,
		"ports_processed", s.processed,
		"completion", fmt.Sprintf("%.2f%%", completionPercentage),
		"ports_saved", s.saved,
		"errors", s.errors)
}

func (s *statsCounter) getStats() (processed, saved, errors int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.processed, s.saved, s.errors
}

// getTotal returns the total targets (thread-safe)
func (s *statsCounter) getTotal() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}
