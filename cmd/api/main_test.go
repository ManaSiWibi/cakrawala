package main

import (
	"net/http/httptest"
	"testing"
)

func TestParseSearchSortDefaultsAndNormalization(t *testing.T) {
	tests := []struct {
		name      string
		sortValue string
		order     string
		wantField string
		wantOrder string
	}{
		{name: "empty defaults", wantField: "s.last_seen", wantOrder: "DESC"},
		{name: "whitespace defaults", sortValue: " \t", order: "  ", wantField: "s.last_seen", wantOrder: "DESC"},
		{name: "case and whitespace normalized", sortValue: "  FIRST_SEEN ", order: " AsC ", wantField: "s.first_seen", wantOrder: "ASC"},
		{name: "ascending", order: "asc", wantField: "s.last_seen", wantOrder: "ASC"},
		{name: "descending", order: "desc", wantField: "s.last_seen", wantOrder: "DESC"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			field, order, err := parseSearchSort(tt.sortValue, tt.order)
			if err != nil || field != tt.wantField || order != tt.wantOrder {
				t.Fatalf("got field=%q order=%q err=%v; want field=%q order=%q", field, order, err, tt.wantField, tt.wantOrder)
			}
		})
	}
}

func TestParseSearchSortAllowedFields(t *testing.T) {
	fields := map[string]string{
		"last_seen":  "s.last_seen",
		"first_seen": "s.first_seen",
		"port":       "s.port",
		"software":   "s.software",
		"version":    "s.version",
		"country":    "h.country_code",
		"city":       "h.city",
		"asn":        "h.asn",
		"ip_address": "h.ip_address",
		"protocol":   "s.protocol",
	}
	for input, want := range fields {
		t.Run(input, func(t *testing.T) {
			field, order, err := parseSearchSort(input, "asc")
			if err != nil || field != want || order != "ASC" {
				t.Fatalf("got field=%q order=%q err=%v; want field=%q order=ASC", field, order, err, want)
			}
		})
	}
}

func TestParseSearchSortRejectsInvalidFieldsAndOrders(t *testing.T) {
	for _, field := range []string{"unknown", "last_seen; DROP TABLE services", "s.last_seen", "port DESC"} {
		t.Run("field "+field, func(t *testing.T) {
			if _, _, err := parseSearchSort(field, "desc"); err == nil {
				t.Fatal("expected invalid sort field error")
			}
		})
	}
	for _, order := range []string{"ascending", "desc; DROP TABLE services", "up", "ASC NULLS FIRST"} {
		t.Run("order "+order, func(t *testing.T) {
			if _, _, err := parseSearchSort("last_seen", order); err == nil {
				t.Fatal("expected invalid sort order error")
			}
		})
	}
}

func TestResolverCountryCode(t *testing.T) {
	tests := []struct {
		tld  string
		want string
	}{
		{tld: "go.id", want: "ID"},
		{tld: "gov.my", want: "MY"},
		{tld: "co.uk", want: "UK"},
		{tld: "com", want: ""},
		{tld: "", want: ""},
		{tld: "id", want: "ID"},
	}
	for _, tt := range tests {
		t.Run(tt.tld, func(t *testing.T) {
			if got := resolverCountryCode(tt.tld); got != tt.want {
				t.Fatalf("resolverCountryCode(%q) = %q, want %q", tt.tld, got, tt.want)
			}
		})
	}
}

func TestParsePagination(t *testing.T) {
	r := httptest.NewRequest("GET", "/search?limit=25&offset=10", nil)
	limit, offset, err := parsePagination(r, 100, 1000)
	if err != nil || limit != 25 || offset != 10 {
		t.Fatalf("got limit=%d offset=%d err=%v", limit, offset, err)
	}
}

func TestValidAPIToken(t *testing.T) {
	r := httptest.NewRequest("GET", "/search", nil)
	r.Header.Set("Authorization", "Bearer secret")
	if !validAPIToken(r, "secret") || validAPIToken(r, "different") {
		t.Fatal("token validation mismatch")
	}
}

func TestCanonicalDomainPath(t *testing.T) {
	domain, parts, err := canonicalDomainPath("/domains/Example.COM/subdomains")
	if err != nil || domain != "example.com" || len(parts) != 2 {
		t.Fatalf("domain=%q parts=%v err=%v", domain, parts, err)
	}
}
