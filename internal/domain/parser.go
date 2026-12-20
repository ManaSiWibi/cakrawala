package domain

import (
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ParsedDomain represents a parsed domain with base and subdomain parts.
type ParsedDomain struct {
	BaseDomain   string
	Subdomain    string
	FullDomain   string
	TLD          string
	IsBaseDomain bool
}

// ParseDomain splits a DNS name using the maintained Mozilla Public Suffix
// List (including private suffixes). Hand-maintained lists eventually merge
// unrelated registrants for suffixes such as github.io and blogspot.com.
func ParseDomain(domainName string) *ParsedDomain {
	full := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainName), "."))
	if !validDNSName(full) {
		return nil
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(full)
	if err != nil {
		return nil
	}
	suffix, _ := publicsuffix.PublicSuffix(full)
	if base == "" || suffix == "" {
		return nil
	}

	subdomain := "@"
	if full != base {
		subdomain = strings.TrimSuffix(full, "."+base)
		if subdomain == "" || subdomain == full {
			return nil
		}
	}
	return &ParsedDomain{BaseDomain: base, Subdomain: subdomain, FullDomain: full, TLD: suffix, IsBaseDomain: full == base}
}

func validDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
