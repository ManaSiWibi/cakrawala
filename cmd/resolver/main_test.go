package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestDNSQuerySlotsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slots := make(chan struct{}, 1)
	started := false
	err := withDNSQuerySlot(ctx, slots, time.Second, func(context.Context) error {
		started = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if started {
		t.Fatal("lookup started after cancellation")
	}
	if len(slots) != 0 {
		t.Fatalf("slot leaked after canceled acquisition: %d", len(slots))
	}
}

func TestDNSQuerySlotsReleased(t *testing.T) {
	slots := make(chan struct{}, 1)
	if err := withDNSQuerySlot(context.Background(), slots, time.Second, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	if len(slots) != 0 {
		t.Fatalf("slot leaked after successful lookup: %d", len(slots))
	}
}

func TestDNSLookupCompleted(t *testing.T) {
	if !dnsLookupCompleted(nil) {
		t.Fatal("nil error should be authoritative")
	}
	if !dnsLookupCompleted(&net.DNSError{Err: "no such host", IsNotFound: true}) {
		t.Fatal("not-found DNS answer should be authoritative")
	}
	if dnsLookupCompleted(context.DeadlineExceeded) {
		t.Fatal("timeout must not be reconciled as an empty answer")
	}
}

func TestParseRecordTypes(t *testing.T) {
	got := parseRecordTypes("A,MX,NS,TXT")
	want := []string{"A", "MX", "NS", "TXT"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseRecordTypesNormalizesCaseAndDedups(t *testing.T) {
	got := parseRecordTypes("a, mx,A,  Mx ")
	want := []string{"A", "MX"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseRecordTypesEmpty(t *testing.T) {
	if got := parseRecordTypes(""); got != nil {
		t.Errorf("got %v, want nil", got)
	}
	if got := parseRecordTypes("   "); got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestIPToLockIDDeterministic(t *testing.T) {
	a := ipToLockID("1.2.3.4")
	b := ipToLockID("1.2.3.4")
	if a != b {
		t.Errorf("ipToLockID not deterministic: %d != %d", a, b)
	}
}

func TestIPToLockIDDiffersAcrossIPs(t *testing.T) {
	a := ipToLockID("1.2.3.4")
	b := ipToLockID("5.6.7.8")
	if a == b {
		t.Errorf("expected different lock IDs for different IPs, both got %d", a)
	}
}

func TestNullString(t *testing.T) {
	if got := nullString(""); got != nil {
		t.Errorf("nullString(\"\") = %v, want nil", got)
	}
	if got := nullString("abc"); got != "abc" {
		t.Errorf("nullString(\"abc\") = %v, want \"abc\"", got)
	}
}

func TestNullInt64(t *testing.T) {
	if got := nullInt64(0); got != nil {
		t.Errorf("nullInt64(0) = %v, want nil", got)
	}
	if got := nullInt64(5); got != int64(5) {
		t.Errorf("nullInt64(5) = %v, want 5", got)
	}
}

func TestReadDomains(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "domains.txt")
	content := "example.com\n\nwww.example.com\nother.org\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	got, err := readDomains(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"example.com", "www.example.com", "other.org"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestReadDomainsMissingFile(t *testing.T) {
	if _, err := readDomains("/nonexistent/path/domains.txt"); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestStatsCounterConcurrency(t *testing.T) {
	s := &statsCounter{total: 100}
	done := make(chan struct{})
	const goroutines = 10
	const perGoroutine = 50
	for i := 0; i < goroutines; i++ {
		go func() {
			for j := 0; j < perGoroutine; j++ {
				s.incSuccess()
				s.addIPs(2)
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < goroutines; i++ {
		<-done
	}
	success, errs, skipped, unresolved, ips := s.getStats()
	if success != int64(goroutines*perGoroutine) {
		t.Errorf("success = %d, want %d", success, goroutines*perGoroutine)
	}
	if ips != int64(goroutines*perGoroutine*2) {
		t.Errorf("ips = %d, want %d", ips, goroutines*perGoroutine*2)
	}
	if errs != 0 || skipped != 0 || unresolved != 0 {
		t.Errorf("expected zero errors/skipped/unresolved, got errs=%d skipped=%d unresolved=%d", errs, skipped, unresolved)
	}
}
