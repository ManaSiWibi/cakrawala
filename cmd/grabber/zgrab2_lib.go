package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"log/slog"

	"github.com/zmap/zgrab2"
	modules "github.com/zmap/zgrab2/modules"
	"github.com/zmap/zgrab2/modules/bacnet"
	"github.com/zmap/zgrab2/modules/fox"
	"github.com/zmap/zgrab2/modules/ftp"
	"github.com/zmap/zgrab2/modules/http"
	"github.com/zmap/zgrab2/modules/imap"
	"github.com/zmap/zgrab2/modules/modbus"
	"github.com/zmap/zgrab2/modules/mongodb"
	"github.com/zmap/zgrab2/modules/mysql"
	"github.com/zmap/zgrab2/modules/ntp"
	"github.com/zmap/zgrab2/modules/oracle"
	"github.com/zmap/zgrab2/modules/pop3"
	"github.com/zmap/zgrab2/modules/postgres"
	"github.com/zmap/zgrab2/modules/redis"
	"github.com/zmap/zgrab2/modules/smb"
	"github.com/zmap/zgrab2/modules/smtp"
	"github.com/zmap/zgrab2/modules/telnet"
)

// scanTargetWithZGrab2 scans a single target using zgrab2 library
// For TLS/HTTPS, targetName should be the domain name (for SNI), otherwise it can be the IP
func scanTargetWithZGrab2(ctx context.Context, protocol string, ip string, targetName string, port int) (zgrab2.ScanStatus, interface{}, error) {
	// Use panic recovery to catch fatal errors from zgrab2 modules
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("Recovered from panic in zgrab2 scan", "protocol", protocol, "ip", ip, "target", targetName, "port", port, "panic", r)
		}
	}()

	// Parse IP address (required for connection)
	ipAddr := net.ParseIP(ip)
	if ipAddr == nil {
		return zgrab2.SCAN_PROTOCOL_ERROR, nil, fmt.Errorf("invalid IP address: %s", ip)
	}

	target := &zgrab2.ScanTarget{
		IP:   ipAddr,
		Port: uint(port),
	}

	// For TLS/HTTPS, set domain name for SNI (Server Name Indication)
	// zgrab2 uses the domain from the target if available
	// We'll use the targetName (domain) for TLS connections
	if (protocol == "tls" || protocol == "https") && targetName != "" && targetName != ip {
		// zgrab2's TLS module will use SNI automatically if we provide the domain
		// The domain is typically set via TLS flags, but we can also set it on the target
		// For now, we'll rely on zgrab2's TLS module to handle SNI based on the connection
		// Note: zgrab2 library may need the domain set via TLS flags, not ScanTarget
		slog.Debug("Using domain for TLS/HTTPS", "ip", ip, "domain", targetName, "port", port)
	}

	protocolLower := strings.ToLower(protocol)

	// Get the appropriate scanner module based on protocol
	scanner, flags, err := getZGrab2Scanner(protocolLower, targetName)
	if err != nil {
		return zgrab2.SCAN_PROTOCOL_ERROR, nil, fmt.Errorf("unsupported protocol %s: %w", protocol, err)
	}

	// Initialize scanner with flags
	if err := scanner.Init(flags); err != nil {
		return zgrab2.SCAN_PROTOCOL_ERROR, nil, fmt.Errorf("failed to init scanner: %w", err)
	}

	// Build the correct dialer group from the scanner's desired configuration
	dialerConfig := scanner.GetDialerGroupConfig()
	dialerGroup, err := dialerConfig.GetDefaultDialerGroupFromConfig()
	if err != nil {
		slog.Warn("Failed to build dialer group", "protocol", protocol, "ip", ip, "port", port, "error", err)
		return zgrab2.SCAN_PROTOCOL_ERROR, nil, fmt.Errorf("failed to build dialer group: %w", err)
	}

	// Perform the scan
	status, result, err := scanner.Scan(ctx, dialerGroup, target)
	if err != nil {
		// Check if error is related to version parsing (common in PostgreSQL module)
		errStr := err.Error()
		if strings.Contains(errStr, "major version") || strings.Contains(errStr, "version") || strings.Contains(errStr, "ParseUint") {
			slog.Debug("Version parsing error in zgrab2 scan (likely from server response)", "protocol", protocol, "ip", ip, "port", port, "error", err)
			return zgrab2.SCAN_APPLICATION_ERROR, nil, nil // Return nil error but non-success status
		}
		// Log scan errors for debugging
		slog.Debug("ZGrab2 scanner.Scan returned error", "protocol", protocol, "ip", ip, "port", port, "target_name", targetName, "status", status, "error", err, "error_string", errStr)
		return status, nil, fmt.Errorf("scan failed: %w", err)
	}

	// Log successful scans for first few
	if status == zgrab2.SCAN_SUCCESS {
		slog.Debug("ZGrab2 scan successful", "protocol", protocol, "ip", ip, "port", port, "target_name", targetName)
	} else {
		slog.Debug("ZGrab2 scan completed with non-success status", "protocol", protocol, "ip", ip, "port", port, "target_name", targetName, "status", status)
	}

	return status, result, nil
}

// getZGrab2Scanner returns the appropriate zgrab2 scanner and flags for the protocol
// For TLS/HTTPS, targetName should be the domain name for SNI
func getZGrab2Scanner(protocol string, targetName string) (zgrab2.Scanner, zgrab2.ScanFlags, error) {
	switch protocol {
	case "http":
		scanner := &http.Scanner{}
		flags := &http.Flags{}
		// Set UserAgent - required by HTTP module (default is "Mozilla/5.0 zgrab/0.x" but we set it explicitly)
		flags.UserAgent = "Mozilla/5.0 (compatible; zgrab2)"
		// Set MaxSize to capture larger response bodies (default is 256 KB, increase to 10 MB for HTML pages)
		flags.MaxSize = 10240 // 10 MB in KB
		// Enable body size field in response
		flags.WithBodyLength = true
		// Follow redirects (default is 0, meaning no redirects are followed)
		// Set to 5 to follow common redirect chains (e.g., HTTP -> HTTPS, www -> non-www)
		flags.MaxRedirects = 5
		// Allow redirects to succeed even if max redirects is exceeded (capture the redirect response)
		flags.RedirectsSucceed = true
		return scanner, flags, nil
	case "https":
		// Use HTTP module for HTTPS - it handles TLS/SSL automatically and captures HTTP response body
		// The HTTP module can connect to HTTPS endpoints and will perform TLS handshake + HTTP request
		scanner := &http.Scanner{}
		flags := &http.Flags{}
		// Set UserAgent - required by HTTP module (default is "Mozilla/5.0 zgrab/0.x" but we set it explicitly)
		flags.UserAgent = "Mozilla/5.0 (compatible; zgrab2)"
		// Enable HTTPS for the HTTP module
		flags.UseHTTPS = true
		// Set MaxSize to capture larger response bodies (default is 256 KB, increase to 10 MB for HTML pages)
		flags.MaxSize = 10240 // 10 MB in KB
		// Enable body size field in response
		flags.WithBodyLength = true
		// Follow redirects (default is 0, meaning no redirects are followed)
		// Set to 5 to follow common redirect chains (e.g., HTTP -> HTTPS, www -> non-www)
		flags.MaxRedirects = 5
		// Allow redirects to succeed even if max redirects is exceeded (capture the redirect response)
		flags.RedirectsSucceed = true
		// Set ServerName (SNI) if domain is provided - HTTP.Flags embeds zgrab2.TLSFlags
		// This is critical for proper TLS handshake with servers that require SNI
		if targetName != "" {
			// Check if targetName is a domain (not an IP)
			if net.ParseIP(targetName) == nil {
				// HTTP.Flags embeds zgrab2.TLSFlags, so we can set ServerName directly
				flags.ServerName = targetName
				slog.Info("Setting HTTPS SNI via HTTP module", "domain", targetName, "note", "TLS handshake will use this domain for SNI")
			} else {
				slog.Info("Target name is an IP, not setting SNI", "target_name", targetName, "note", "SNI requires a domain name")
			}
		} else {
			slog.Info("No target name provided for HTTPS", "note", "SNI will not be set")
		}
		return scanner, flags, nil
	case "ssh":
		scanner := &modules.SSHScanner{}
		flags := &modules.SSHFlags{}
		return scanner, flags, nil
	case "tls":
		scanner := &modules.TLSScanner{}
		flags := &modules.TLSFlags{}
		// Set ServerName (SNI) if domain is provided
		if targetName != "" {
			// Check if targetName is a domain (not an IP)
			if net.ParseIP(targetName) == nil {
				flags.ServerName = targetName
				slog.Debug("Setting TLS SNI", "domain", targetName)
			}
		}
		return scanner, flags, nil
	case "smtp":
		scanner := &smtp.Scanner{}
		flags := &smtp.Flags{}
		return scanner, flags, nil
	case "ftp":
		scanner := &ftp.Scanner{}
		flags := &ftp.Flags{}
		return scanner, flags, nil
	case "imap":
		scanner := &imap.Scanner{}
		flags := &imap.Flags{}
		return scanner, flags, nil
	case "pop3":
		scanner := &pop3.Scanner{}
		flags := &pop3.Flags{}
		return scanner, flags, nil
	case "mongodb":
		scanner := &mongodb.Scanner{}
		flags := &mongodb.Flags{}
		return scanner, flags, nil
	case "mysql":
		scanner := &mysql.Scanner{}
		flags := &mysql.Flags{}
		return scanner, flags, nil
	case "postgres":
		scanner := &postgres.Scanner{}
		flags := &postgres.Flags{}
		return scanner, flags, nil
	case "redis":
		scanner := &redis.Scanner{}
		flags := &redis.Flags{}
		return scanner, flags, nil
	case "telnet":
		scanner := &telnet.Scanner{}
		flags := &telnet.Flags{}
		return scanner, flags, nil
	case "bacnet":
		scanner := &bacnet.Scanner{}
		flags := &bacnet.Flags{}
		return scanner, flags, nil
	case "fox":
		scanner := &fox.Scanner{}
		flags := &fox.Flags{}
		return scanner, flags, nil
	case "modbus":
		scanner := &modbus.Scanner{}
		flags := &modbus.Flags{}
		return scanner, flags, nil
	case "ntp":
		scanner := &ntp.Scanner{}
		flags := &ntp.Flags{}
		return scanner, flags, nil
	case "oracle":
		scanner := &oracle.Scanner{}
		flags := &oracle.Flags{}
		return scanner, flags, nil
	case "smb":
		scanner := &smb.Scanner{}
		flags := &smb.Flags{}
		return scanner, flags, nil
	default:
		return nil, nil, fmt.Errorf("unsupported protocol: %s", protocol)
	}
}

// runZGrab2BatchLib scans a batch of targets using zgrab2 library
func runZGrab2BatchLib(ctx context.Context, protocol string, targets []targetInfo) ([]ZGrabResult, error) {
	var results []ZGrabResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Track completed scans for progress logging
	var completedCount int64
	var successCount int64
	var errorCount int64

	// Add timeout context (30 seconds per target should be enough)
	scanCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// Scan targets concurrently
	for _, target := range targets {
		wg.Add(1)
		go func(t targetInfo) {
			defer wg.Done()
			// Add panic recovery to prevent one bad scan from crashing the entire batch
			defer func() {
				if r := recover(); r != nil {
					atomic.AddInt64(&errorCount, 1)
					atomic.AddInt64(&completedCount, 1)
					slog.Warn("Recovered from panic in zgrab2 batch scan", "protocol", protocol, "ip", t.ip, "port", t.port, "panic", r)
				}
			}()

			portNum, err := strconv.Atoi(t.port)
			if err != nil {
				atomic.AddInt64(&errorCount, 1)
				atomic.AddInt64(&completedCount, 1)
				slog.Warn("Failed to parse port", "ip", t.ip, "port", t.port, "error", err)
				return
			}

			// Perform scan with timeout
			// Use targetName (domain) for TLS/HTTPS, IP for others
			// Log first few to verify we're using domain
			if atomic.LoadInt64(&completedCount) < 5 {
				slog.Info("Starting zgrab2 scan", "ip", t.ip, "target_name", t.targetName, "port", portNum, "protocol", protocol, "using_domain", t.targetName != t.ip)
			}
			status, scanResult, err := scanTargetWithZGrab2(scanCtx, protocol, t.ip, t.targetName, portNum)

			// Check if context was cancelled (timeout)
			if scanCtx.Err() == context.DeadlineExceeded {
				atomic.AddInt64(&errorCount, 1)
				atomic.AddInt64(&completedCount, 1)
				// Log timeouts at INFO level for first few
				mu.Lock()
				currentErrorCount := int(atomic.LoadInt64(&errorCount))
				mu.Unlock()
				if currentErrorCount <= 10 {
					slog.Info("ZGrab2 scan timed out", "ip", t.ip, "port", portNum, "protocol", protocol, "target_name", t.targetName, "timeout_seconds", 30)
				} else {
					slog.Debug("ZGrab2 scan timed out", "ip", t.ip, "port", portNum, "protocol", protocol)
				}
				return
			}

			if err != nil {
				atomic.AddInt64(&errorCount, 1)
				atomic.AddInt64(&completedCount, 1)
				// Check if this is a version parsing error and handle gracefully
				errStr := err.Error()
				if strings.Contains(errStr, "major version") || strings.Contains(errStr, "ParseUint") || strings.Contains(errStr, "parsing \"\"") {
					slog.Debug("Version parsing error in zgrab2 scan (skipping target)", "ip", t.ip, "port", portNum, "protocol", protocol, "error", err)
					return
				}
				// Log errors at INFO level for first few to debug issues
				mu.Lock()
				currentErrorCount := int(atomic.LoadInt64(&errorCount))
				mu.Unlock()
				if currentErrorCount <= 10 {
					slog.Info("ZGrab2 scan failed with error", "ip", t.ip, "port", portNum, "protocol", protocol, "status", status, "error", err, "error_string", errStr)
				} else {
					slog.Debug("ZGrab2 scan failed", "ip", t.ip, "port", portNum, "status", status, "error", err)
				}
				return
			}

			// Only process successful scans
			if status != zgrab2.SCAN_SUCCESS {
				atomic.AddInt64(&errorCount, 1)
				atomic.AddInt64(&completedCount, 1)
				// Log non-success statuses at INFO level for first few to debug
				mu.Lock()
				currentErrorCount := int(atomic.LoadInt64(&errorCount))
				mu.Unlock()
				if currentErrorCount <= 10 {
					slog.Info("ZGrab2 scan not successful", "ip", t.ip, "port", portNum, "protocol", protocol, "status", status)
				} else {
					slog.Debug("ZGrab2 scan not successful", "ip", t.ip, "port", portNum, "status", status)
				}
				return
			}

			// Convert scan result to our ZGrabResult format
			zgrabResult := convertScanResult(scanResult, t.ip, portNum, protocol)

			// Log first few successful conversions for verification
			mu.Lock()
			currentResultCount := len(results)
			mu.Unlock()

			if currentResultCount < 3 {
				dataKeys := make([]string, 0, len(zgrabResult.Data))
				for k := range zgrabResult.Data {
					dataKeys = append(dataKeys, k)
				}
				slog.Info("Converted ZGrab2 result", "ip", t.ip, "port", portNum, "protocol", protocol, "data_keys", dataKeys)
			}

			mu.Lock()
			results = append(results, zgrabResult)
			mu.Unlock()

			atomic.AddInt64(&successCount, 1)
			atomic.AddInt64(&completedCount, 1)
		}(target)
	}

	// Wait for all scans with progress logging
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	// Log progress every 5 seconds while waiting
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			// All scans completed
			finalCompleted := atomic.LoadInt64(&completedCount)
			finalSuccess := atomic.LoadInt64(&successCount)
			finalErrors := atomic.LoadInt64(&errorCount)
			slog.Info("ZGrab2 batch scan completed", "total_targets", len(targets), "completed", finalCompleted, "success", finalSuccess, "errors", finalErrors, "results", len(results))
			return results, nil
		case <-ticker.C:
			// Log progress
			completed := atomic.LoadInt64(&completedCount)
			success := atomic.LoadInt64(&successCount)
			errors := atomic.LoadInt64(&errorCount)
			remaining := len(targets) - int(completed)
			slog.Info("ZGrab2 batch scan progress", "completed", completed, "success", success, "errors", errors, "remaining", remaining, "total", len(targets))
		case <-ctx.Done():
			// Parent context cancelled
			slog.Warn("ZGrab2 batch scan cancelled", "completed", atomic.LoadInt64(&completedCount), "results", len(results))
			return results, ctx.Err()
		}
	}
}

// convertScanResult converts zgrab2's scan result to our ZGrabResult format
func convertScanResult(result interface{}, ip string, port int, protocol string) ZGrabResult {
	zgrabResult := ZGrabResult{
		IP:   ip,
		Port: port,
		Data: make(map[string]interface{}),
	}

	// Marshal the result data to JSON and unmarshal it into our format
	if result != nil {
		if dataBytes, err := json.Marshal(result); err == nil {
			// Create a map with the protocol as the key
			var resultMap map[string]interface{}
			if err := json.Unmarshal(dataBytes, &resultMap); err == nil {
				// Store the result under the protocol key
				zgrabResult.Data[strings.ToLower(protocol)] = resultMap
			} else {
				// If unmarshaling fails, store raw JSON
				zgrabResult.Data[strings.ToLower(protocol)] = json.RawMessage(dataBytes)
				slog.Debug("Failed to unmarshal zgrab2 result, storing as raw JSON", "ip", ip, "port", port, "protocol", protocol, "error", err)
			}
		} else {
			slog.Debug("Failed to marshal zgrab2 result", "ip", ip, "port", port, "protocol", protocol, "error", err)
		}
	} else {
		slog.Debug("ZGrab2 returned nil result", "ip", ip, "port", port, "protocol", protocol)
	}

	return zgrabResult
}
