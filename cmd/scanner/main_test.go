package main

import (
	"reflect"
	"testing"
)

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
