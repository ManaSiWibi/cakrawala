package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cakrawala/internal/db"
)

func TestScannerUpsertReactivatesAndRefreshesIdentifiedService(t *testing.T) {
	for _, fragment := range []string{"UPDATE services existing", "inactive_at = NULL", "existing.host_id = $2 AND existing.port = $3"} {
		if !strings.Contains(scannerServiceUpsertSQL, fragment) {
			t.Fatalf("scanner upsert missing %q", fragment)
		}
	}
}

func TestParsePortsSingle(t *testing.T) {
	got, err := parsePorts("443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []int{443}) {
		t.Errorf("got %v", got)
	}
}

func TestParsePortsCommaList(t *testing.T) {
	got, err := parsePorts("80,443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []int{80, 443}) {
		t.Errorf("got %v", got)
	}
}

func TestParsePortsRange(t *testing.T) {
	got, err := parsePorts("1-5")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []int{1, 2, 3, 4, 5}) {
		t.Errorf("got %v", got)
	}
}

func TestParsePortsMixedAndSorted(t *testing.T) {
	got, err := parsePorts("8080-8082,80,443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{80, 443, 8080, 8081, 8082}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParsePortsDeduplicates(t *testing.T) {
	got, err := parsePorts("443,443,1-3,2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{1, 2, 3, 443}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParsePortsEmpty(t *testing.T) {
	got, err := parsePorts("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestParsePortsOutOfRangeFiltered(t *testing.T) {
	got, err := parsePorts("0,70000,443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []int{443}) {
		t.Errorf("got %v, want [443]", got)
	}
}

func TestParsePortsInvalidRange(t *testing.T) {
	if _, err := parsePorts("10-5"); err == nil {
		t.Error("expected error for start > end")
	}
	if _, err := parsePorts("abc-5"); err == nil {
		t.Error("expected error for non-numeric range start")
	}
	if _, err := parsePorts("1-2-3"); err == nil {
		t.Error("expected error for malformed range")
	}
}

func TestParsePortsLargeRangeIsFast(t *testing.T) {
	// Regression test: parsePorts previously sorted with a hand-rolled O(n^2)
	// bubble sort, which made a full port range take an unacceptable amount of
	// time. sort.Ints keeps this well within a fraction of a second.
	got, err := parsePorts("1-65535")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 65535 {
		t.Fatalf("got %d ports, want 65535", len(got))
	}
	if got[0] != 1 || got[len(got)-1] != 65535 {
		t.Fatalf("got range [%d, %d], want [1, 65535]", got[0], got[len(got)-1])
	}
	for i := 1; i < len(got); i++ {
		if got[i] <= got[i-1] {
			t.Fatalf("result not strictly sorted at index %d: %d <= %d", i, got[i], got[i-1])
		}
	}
}

func TestParseHostIDs(t *testing.T) {
	got, err := parseHostIDs("1,2,3")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []int64{1, 2, 3}) {
		t.Errorf("got %v", got)
	}
}

func TestParseHostIDsTrimsWhitespace(t *testing.T) {
	got, err := parseHostIDs(" 1 , 2 ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []int64{1, 2}) {
		t.Errorf("got %v", got)
	}
}

func TestParseHostIDsEmpty(t *testing.T) {
	got, err := parseHostIDs("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestParseHostIDsInvalid(t *testing.T) {
	if _, err := parseHostIDs("1,abc,3"); err == nil {
		t.Error("expected error for non-numeric host ID")
	}
}

func TestStatsCounterConcurrentIncrement(t *testing.T) {
	s := &statsCounter{total: 1000}
	done := make(chan struct{})
	const goroutines = 10
	const perGoroutine = 100
	for i := 0; i < goroutines; i++ {
		go func() {
			for j := 0; j < perGoroutine; j++ {
				s.incProcessed()
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < goroutines; i++ {
		<-done
	}
	processed, _, _ := s.getStats()
	if processed != int64(goroutines*perGoroutine) {
		t.Errorf("processed = %d, want %d", processed, goroutines*perGoroutine)
	}
}

func TestStatsCounterMarkHostProcessedDedups(t *testing.T) {
	s := &statsCounter{hostsProcessed: make(map[int64]bool)}
	s.markHostProcessed(1)
	s.markHostProcessed(1)
	s.markHostProcessed(2)
	if got := s.getHostsProcessedCount(); got != 2 {
		t.Errorf("hosts processed = %d, want 2", got)
	}
}

func TestServiceLockIDDeterministic(t *testing.T) {
	first := db.ServiceLockID(42, 443)
	if first != db.ServiceLockID(42, 443) {
		t.Fatal("service lock ID is not deterministic")
	}
	if first == db.ServiceLockID(43, 443) || first == db.ServiceLockID(42, 8443) {
		t.Fatal("different host/port pairs unexpectedly share the lock ID")
	}
}

func TestScanDedupKeysOnHostPortAndProtocol(t *testing.T) {
	d := &scanDedup{seen: make(map[scanResult]struct{})}
	base := scanResult{hostID: 1, port: 443, proto: "tcp"}
	if !d.first(base) {
		t.Fatal("first sighting must pass")
	}
	if d.first(base) {
		t.Fatal("repeat sighting must be dropped")
	}
	for name, other := range map[string]scanResult{
		"other host":     {hostID: 2, port: 443, proto: "tcp"},
		"other port":     {hostID: 1, port: 8443, proto: "tcp"},
		"other protocol": {hostID: 1, port: 443, proto: "udp"},
	} {
		if !d.first(other) {
			t.Fatalf("%s must not be treated as a duplicate", name)
		}
	}
}

func TestClassifyScanBatchResultKeepsEveryStatement(t *testing.T) {
	items := []scanBatchItem{
		{result: scanResult{hostID: 1, port: 80}},
		{result: scanResult{hostID: 2, port: 443}},
		{result: scanResult{hostID: 3, port: 22}},
	}
	saved, failed := classifyScanBatchResult(items, []error{nil, errors.New("transient"), nil})
	if len(saved) != 2 || len(failed) != 1 || failed[0].result.hostID != 2 {
		t.Fatalf("saved=%+v failed=%+v; expected only second item to fail", saved, failed)
	}
	if failed[0].lastErr == nil || failed[0].lastErr.Error() != "transient" {
		t.Fatalf("failed item lastErr = %v, want the statement error for the sink", failed[0].lastErr)
	}
	if got := scannerRetryDelay(99); got != scannerRetryMaxDelay {
		t.Fatalf("retry delay = %v, want bounded %v", got, scannerRetryMaxDelay)
	}
}

func TestWaitScannerRetryHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitScannerRetry(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitScannerRetry error = %v, want context canceled", err)
	}
}
