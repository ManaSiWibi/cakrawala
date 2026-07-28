package domain

import "testing"

func TestParseDomainNil(t *testing.T) {
	if got := ParseDomain(""); got != nil {
		t.Fatalf("expected nil for empty input, got %+v", got)
	}
	if got := ParseDomain("localhost"); got != nil {
		t.Fatalf("expected nil for single-label input, got %+v", got)
	}
}

func TestParseDomainBasic(t *testing.T) {
	pd := ParseDomain("example.com")
	if pd == nil {
		t.Fatal("expected non-nil result")
	}
	if pd.BaseDomain != "example.com" || pd.TLD != "com" || pd.Subdomain != "@" || !pd.IsBaseDomain {
		t.Fatalf("unexpected result: %+v", pd)
	}
	if pd.FullDomain != "example.com" {
		t.Fatalf("FullDomain = %q", pd.FullDomain)
	}
}

func TestParseDomainWithSubdomain(t *testing.T) {
	pd := ParseDomain("www.example.com")
	if pd == nil {
		t.Fatal("expected non-nil result")
	}
	if pd.BaseDomain != "example.com" || pd.Subdomain != "www" || pd.IsBaseDomain {
		t.Fatalf("unexpected result: %+v", pd)
	}
}

func TestParseDomainMultiLevelSubdomain(t *testing.T) {
	pd := ParseDomain("a.b.example.com")
	if pd == nil {
		t.Fatal("expected non-nil result")
	}
	if pd.BaseDomain != "example.com" || pd.Subdomain != "a.b" {
		t.Fatalf("unexpected result: %+v", pd)
	}
}

func TestParseDomainNormalizesCaseAndWhitespace(t *testing.T) {
	pd := ParseDomain("  WWW.Example.COM  ")
	if pd == nil {
		t.Fatal("expected non-nil result")
	}
	if pd.FullDomain != "www.example.com" || pd.BaseDomain != "example.com" || pd.Subdomain != "www" {
		t.Fatalf("unexpected result: %+v", pd)
	}
}

func TestParseDomainSecondLevelTLDs(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantTLD    string
		wantBase   string
		wantSub    string
		wantIsBase bool
	}{
		// Indonesian
		{"id-or", "echo.or.id", "or.id", "echo.or.id", "@", true},
		{"id-or-with-sub", "www.echo.or.id", "or.id", "echo.or.id", "www", false},
		{"id-co", "example.co.id", "co.id", "example.co.id", "@", true},
		{"id-go", "example.go.id", "go.id", "example.go.id", "@", true},
		// Generic co.uk-style (handled by the generic isSecondLevelTLD fallback)
		{"uk-co", "example.co.uk", "co.uk", "example.co.uk", "@", true},
		{"uk-co-with-sub", "www.example.co.uk", "co.uk", "example.co.uk", "www", false},
		{"uk-org", "example.org.uk", "org.uk", "example.org.uk", "@", true},
		// Malaysia
		{"my-com", "example.com.my", "com.my", "example.com.my", "@", true},
		// Australia
		{"au-com", "example.com.au", "com.au", "example.com.au", "@", true},
		// Singapore
		{"sg-com", "example.com.sg", "com.sg", "example.com.sg", "@", true},
		// Philippines
		{"ph-com", "example.com.ph", "com.ph", "example.com.ph", "@", true},
		// Thailand
		{"th-co", "example.co.th", "co.th", "example.co.th", "@", true},
		// United States (state code second-level)
		{"us-ca", "example.ca.us", "ca.us", "example.ca.us", "@", true},
		// France
		{"fr-gouv", "legifrance.gouv.fr", "gouv.fr", "legifrance.gouv.fr", "@", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pd := ParseDomain(tt.input)
			if pd == nil {
				t.Fatal("expected non-nil result")
			}
			if pd.TLD != tt.wantTLD {
				t.Errorf("TLD = %q, want %q", pd.TLD, tt.wantTLD)
			}
			if pd.BaseDomain != tt.wantBase {
				t.Errorf("BaseDomain = %q, want %q", pd.BaseDomain, tt.wantBase)
			}
			if pd.Subdomain != tt.wantSub {
				t.Errorf("Subdomain = %q, want %q", pd.Subdomain, tt.wantSub)
			}
			if pd.IsBaseDomain != tt.wantIsBase {
				t.Errorf("IsBaseDomain = %v, want %v", pd.IsBaseDomain, tt.wantIsBase)
			}
		})
	}
}

func TestIsUSStateCode(t *testing.T) {
	if !isUSStateCode("ca") {
		t.Error("expected 'ca' to be a valid US state code")
	}
	if isUSStateCode("zz") {
		t.Error("expected 'zz' to not be a valid US state code")
	}
}

func TestIsSecondLevelTLD(t *testing.T) {
	for _, s := range []string{"co", "com", "org", "net", "gov", "ac", "sch", "or"} {
		if !isSecondLevelTLD(s) {
			t.Errorf("expected %q to be a recognized second-level TLD label", s)
		}
	}
	if isSecondLevelTLD("notasld") {
		t.Error("expected 'notasld' to not be a recognized second-level TLD label")
	}
}
