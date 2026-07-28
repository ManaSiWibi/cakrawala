package geoip

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// requireIPInfoDB skips the test unless an IPinfo MMDB is reachable.
//
// The database paths in setup-env.sh are relative to the repository root ("./
// ipinfo_lite.mmdb"), but `go test` runs each package in its own directory, so a
// relative path has to be re-anchored to the module root before the enricher can
// open it. Rewriting the env var here keeps that detail out of production code.
func requireIPInfoDB(t testing.TB) {
	t.Helper()

	path := os.Getenv("IPINFO_DB")
	if path == "" {
		t.Skip("IPINFO_DB not set")
	}
	if _, err := os.Stat(path); err == nil {
		return
	}
	if filepath.IsAbs(path) {
		t.Skipf("IPINFO_DB %q does not exist", path)
	}

	dir, err := os.Getwd()
	if err != nil {
		t.Skipf("cannot determine working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skipf("IPINFO_DB %q not found and no module root above %s", path, dir)
		}
		dir = parent
	}

	resolved := filepath.Join(dir, path)
	if _, err := os.Stat(resolved); err != nil {
		t.Skipf("IPINFO_DB %q not found at %s", path, resolved)
	}
	t.Setenv("IPINFO_DB", resolved)
}

func TestParseASN(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want uint32
	}{
		{"ipinfo prefixed form", "AS15169", 15169},
		{"bare number", "13335", 13335},
		{"empty", "", 0},
		{"prefix only", "AS", 0},
		{"not a number", "ASNXX", 0},
		{"negative", "AS-1", 0},
		{"overflow past uint32", "AS4294967296", 0},
		{"max uint32", "AS4294967295", 4294967295},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseASN(tt.in); got != tt.want {
				t.Errorf("parseASN(%q) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

// TestEnrichIPInfo exercises the real IPinfo MMDB when one is configured. It is
// skipped when IPINFO_DB is unset so the suite still runs without the database.
func TestEnrichIPInfo(t *testing.T) {
	requireIPInfoDB(t)

	enricher, err := NewEnricher()
	if err != nil {
		t.Fatalf("NewEnricher: %v", err)
	}
	defer enricher.Close()

	if !enricher.useIPInfo {
		t.Skip("not using an IPInfo database")
	}

	tests := []struct {
		ip           string
		wantASN      uint32
		wantCountry  string
		wantASDomain string
	}{
		{"8.8.8.8", 15169, "US", "google.com"},
		{"1.1.1.1", 13335, "AU", "cloudflare.com"},
		{"2001:4860:4860::8888", 15169, "US", "google.com"},
	}

	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			data, err := enricher.Enrich(net.ParseIP(tt.ip))
			if err != nil {
				t.Fatalf("Enrich(%s): %v", tt.ip, err)
			}
			if data.ASN != tt.wantASN {
				t.Errorf("ASN = %d, want %d", data.ASN, tt.wantASN)
			}
			if data.CountryCode != tt.wantCountry {
				t.Errorf("CountryCode = %q, want %q", data.CountryCode, tt.wantCountry)
			}
			if data.ASDomain != tt.wantASDomain {
				t.Errorf("ASDomain = %q, want %q", data.ASDomain, tt.wantASDomain)
			}
			if data.Organization == "" {
				t.Error("Organization is empty, want the AS name")
			}
			if data.ContinentCode == "" {
				t.Error("ContinentCode is empty")
			}
		})
	}
}

// An unroutable address has no record; Enrich must return empty data rather than error.
func TestEnrichUnknownIP(t *testing.T) {
	requireIPInfoDB(t)

	enricher, err := NewEnricher()
	if err != nil {
		t.Fatalf("NewEnricher: %v", err)
	}
	defer enricher.Close()

	data, err := enricher.Enrich(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if data.ASN != 0 || data.CountryCode != "" {
		t.Errorf("expected empty data for loopback, got %+v", data)
	}
}

func BenchmarkEnrich(b *testing.B) {
	requireIPInfoDB(b)

	enricher, err := NewEnricher()
	if err != nil {
		b.Fatalf("NewEnricher: %v", err)
	}
	defer enricher.Close()

	ip := net.ParseIP("8.8.8.8")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := enricher.Enrich(ip); err != nil {
			b.Fatal(err)
		}
	}
}
