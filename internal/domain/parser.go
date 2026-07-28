package domain

import (
	"strings"
)

// ParsedDomain represents a parsed domain with base and subdomain parts
type ParsedDomain struct {
	BaseDomain   string // e.g., "example.com"
	Subdomain    string // e.g., "www" or "" for root
	FullDomain   string // e.g., "www.example.com" or "example.com"
	TLD          string // e.g., "com"
	IsBaseDomain bool   // true if this is a root domain (no subdomain)
}

// ParseDomain parses a domain name into its components
// Handles edge cases like:
// - "example.com" -> base domain, no subdomain
// - "www.example.com" -> base: "example.com", subdomain: "www"
// - "sub1.sub2.example.com" -> base: "example.com", subdomain: "sub1.sub2"
func ParseDomain(domainName string) *ParsedDomain {
	domainName = strings.ToLower(strings.TrimSpace(domainName))
	if domainName == "" {
		return nil
	}

	pd := &ParsedDomain{
		FullDomain: domainName,
	}

	// Split by dots
	parts := strings.Split(domainName, ".")

	if len(parts) < 2 {
		// Invalid domain (need at least domain.tld)
		return nil
	}

	// Determine if we have a second-level TLD (e.g., .co.uk, .com.au, .or.id)
	// Indonesian domains (.or.id, .co.id, etc.) are treated as second-level TLDs
	lastPart := parts[len(parts)-1]
	secondToLast := ""
	if len(parts) >= 2 {
		secondToLast = parts[len(parts)-2]
	}

	// Check if this is an Indonesian domain (ends with .or.id, .co.id, .go.id, .net.id, .desa.id, .ponpes.id, .mil.id, etc.)
	// Complete list of Indonesian second-level TLDs:
	// .co.id, .or.id, .sch.id, .ac.id, .biz.id, .my.id, .web.id, .go.id, .net.id, .desa.id, .ponpes.id, .mil.id
	isIndonesianDomain := lastPart == "id" && len(parts) >= 3 &&
		(secondToLast == "or" || secondToLast == "co" || secondToLast == "sch" || secondToLast == "ac" ||
			secondToLast == "biz" || secondToLast == "my" || secondToLast == "web" || secondToLast == "go" ||
			secondToLast == "net" || secondToLast == "desa" || secondToLast == "ponpes" || secondToLast == "mil")

	// Check if this is a Malaysian domain (ends with .com.my, .net.my, .org.my, .edu.my, .gov.my, .mil.my, .name.my, .biz.my, .coop.my)
	// Complete list of Malaysian second-level TLDs:
	// .com.my, .net.my, .org.my, .edu.my, .gov.my, .mil.my, .name.my, .biz.my, .coop.my
	// Note: .my is the base TLD (not a second-level TLD)
	isMalaysianDomain := lastPart == "my" && len(parts) >= 3 &&
		(secondToLast == "com" || secondToLast == "net" || secondToLast == "org" || secondToLast == "edu" ||
			secondToLast == "gov" || secondToLast == "mil" || secondToLast == "name" || secondToLast == "biz" ||
			secondToLast == "coop")

	// Check if this is an Australian domain (ends with .com.au, .net.au, .org.au, .edu.au, .gov.au, .asn.au, .id.au, .csiro.au)
	// Complete list of Australian second-level TLDs:
	// .com.au, .net.au, .org.au, .edu.au, .gov.au, .asn.au, .id.au, .csiro.au
	// Note: .au is the base TLD (not a second-level TLD)
	isAustralianDomain := lastPart == "au" && len(parts) >= 3 &&
		(secondToLast == "com" || secondToLast == "net" || secondToLast == "org" || secondToLast == "edu" ||
			secondToLast == "gov" || secondToLast == "asn" || secondToLast == "id" || secondToLast == "csiro")

	// Check if this is a Singapore domain (ends with .com.sg, .net.sg, .org.sg, .gov.sg, .edu.sg, .per.sg)
	// Complete list of Singapore second-level TLDs:
	// .com.sg, .net.sg, .org.sg, .gov.sg, .edu.sg, .per.sg
	// Note: .sg is the base TLD (not a second-level TLD)
	// IDN TLDs (.新加坡, .சிங்கப்பூர்) are handled automatically as they appear as the last part
	isSingaporeDomain := lastPart == "sg" && len(parts) >= 3 &&
		(secondToLast == "com" || secondToLast == "net" || secondToLast == "org" || secondToLast == "gov" ||
			secondToLast == "edu" || secondToLast == "per")

	// Check if this is a Philippine domain (ends with .com.ph, .net.ph, .org.ph, .gov.ph, .edu.ph)
	// Complete list of Philippine second-level TLDs:
	// .com.ph, .net.ph, .org.ph, .gov.ph, .edu.ph
	// Note: .ph is the base TLD (not a second-level TLD)
	isPhilippineDomain := lastPart == "ph" && len(parts) >= 3 &&
		(secondToLast == "com" || secondToLast == "net" || secondToLast == "org" || secondToLast == "gov" ||
			secondToLast == "edu")

	// Check if this is a Cambodia domain (ends with .com.kh, .net.kh, .org.kh, .gov.kh, .edu.kh, .mil.kh, .per.kh)
	// Complete list of Cambodia second-level TLDs:
	// .com.kh, .net.kh, .org.kh, .gov.kh, .edu.kh, .mil.kh, .per.kh
	// Note: .kh is the base TLD (not a second-level TLD)
	isCambodiaDomain := lastPart == "kh" && len(parts) >= 3 &&
		(secondToLast == "com" || secondToLast == "net" || secondToLast == "org" || secondToLast == "gov" ||
			secondToLast == "edu" || secondToLast == "mil" || secondToLast == "per")

	// Check if this is a Thailand domain (ends with .ac.th, .co.th, .go.th, .mi.th, .or.th, .net.th, .in.th)
	// Complete list of Thailand second-level TLDs:
	// .ac.th, .co.th, .go.th, .mi.th, .or.th, .net.th, .in.th
	// Note: .th is the base TLD (not a second-level TLD)
	// IDN TLDs (.ศึกษา.ไทย, .ธุรกิจ.ไทย, .รัฐบาล.ไทย, .ทหาร.ไทย, .องค์กร.ไทย, .เน็ต.ไทย, .ไทย) are handled automatically
	isThailandDomain := lastPart == "th" && len(parts) >= 3 &&
		(secondToLast == "ac" || secondToLast == "co" || secondToLast == "go" || secondToLast == "mi" ||
			secondToLast == "or" || secondToLast == "net" || secondToLast == "in")

	// Check if this is a United States domain (ends with .<state>.us, .k12.us, or .{com,net,org,edu,gov}.us)
	// Common second-levels: state codes (e.g., ca.us, ny.us, tx.us, dc.us, pr.us, etc.), k12.us, and some organizational SLDs
	isUnitedStatesDomain := lastPart == "us" && len(parts) >= 3 &&
		(isUSStateCode(secondToLast) ||
			secondToLast == "k12" || secondToLast == "com" || secondToLast == "net" ||
			secondToLast == "org" || secondToLast == "edu" || secondToLast == "gov" ||
			secondToLast == "dni" || secondToLast == "fed" || secondToLast == "isa" || secondToLast == "nsn")

	// Check if this is a France domain (ends with .gouv.fr and common SLDs like .asso.fr, .nom.fr)
	// Focus: .gouv.fr for government; include a couple of widely used SLDs
	isFranceDomain := lastPart == "fr" && len(parts) >= 3 &&
		(secondToLast == "gouv" || secondToLast == "asso" || secondToLast == "nom")

	// Check for second-level TLD (including Indonesian, Malaysian, Singapore, Philippine, Cambodia, Thailand, and Australian domains)
	hasSecondLevelTLD := len(parts) >= 3 && (isSecondLevelTLD(secondToLast) || isIndonesianDomain || isMalaysianDomain || isSingaporeDomain || isPhilippineDomain || isCambodiaDomain || isThailandDomain || isAustralianDomain || isUnitedStatesDomain || isFranceDomain)

	var baseDomainParts []string
	if hasSecondLevelTLD {
		if isIndonesianDomain {
			// Indonesian domains: TLD is "or.id", "co.id", etc.
			// e.g., "echo.or.id" -> TLD is "or.id", base is "echo"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isMalaysianDomain {
			// Malaysian domains: TLD is "com.my", "net.my", etc.
			// e.g., "example.com.my" -> TLD is "com.my", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isSingaporeDomain {
			// Singapore domains: TLD is "com.sg", "net.sg", etc.
			// e.g., "example.com.sg" -> TLD is "com.sg", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isPhilippineDomain {
			// Philippine domains: TLD is "com.ph", "net.ph", etc.
			// e.g., "example.com.ph" -> TLD is "com.ph", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isCambodiaDomain {
			// Cambodia domains: TLD is "com.kh", "net.kh", etc.
			// e.g., "example.com.kh" -> TLD is "com.kh", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isThailandDomain {
			// Thailand domains: TLD is "ac.th", "co.th", etc.
			// e.g., "example.co.th" -> TLD is "co.th", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isAustralianDomain {
			// Australian domains: TLD is "com.au", "net.au", etc.
			// e.g., "example.com.au" -> TLD is "com.au", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isUnitedStatesDomain {
			// United States domains: TLD is "<state>.us", "k12.us", or "<org>.us"
			// e.g., "example.ca.us" -> TLD is "ca.us", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else if isFranceDomain {
			// France domains: TLD is "gouv.fr", "asso.fr", "nom.fr"
			// e.g., "www.legifrance.gouv.fr" -> TLD is "gouv.fr", base is "legifrance"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		} else {
			// Other second-level TLDs: e.g., "example.co.uk" -> TLD is "co.uk", base is "example"
			pd.TLD = secondToLast + "." + lastPart
			baseDomainParts = []string{parts[len(parts)-3], pd.TLD}
			// Subdomain parts are everything before the base domain
			if len(parts) > 3 {
				pd.Subdomain = strings.Join(parts[:len(parts)-3], ".")
				pd.IsBaseDomain = false
			} else {
				pd.Subdomain = "@"
				pd.IsBaseDomain = true
			}
		}
	} else {
		// Standard domain (e.g., "example.com" or "www.example.com")
		pd.TLD = lastPart
		// Base domain is last 2 parts
		baseDomainParts = parts[len(parts)-2:]
		// Subdomain parts are everything before the base domain
		if len(parts) > 2 {
			pd.Subdomain = strings.Join(parts[:len(parts)-2], ".")
			pd.IsBaseDomain = false
		} else {
			pd.Subdomain = "@"
			pd.IsBaseDomain = true
		}
	}

	pd.BaseDomain = strings.Join(baseDomainParts, ".")

	return pd
}

// isSecondLevelTLD checks if a string is a common second-level TLD
func isSecondLevelTLD(s string) bool {
	secondLevelTLDs := map[string]bool{
		"co":  true, // .co.uk, .co.za
		"com": true, // .com.au, .com.br
		"org": true, // .org.uk
		"net": true, // .net.au
		"gov": true, // .gov.uk
		"ac":  true, // .ac.uk
		"sch": true, // .sch.uk
		"or":  true, // .or.xx
	}
	return secondLevelTLDs[s]
}

// isUSStateCode returns true if s is a valid US state/territory code (lowercase)
func isUSStateCode(s string) bool {
	switch s {
	case "al", "ak", "az", "ar", "ca", "co", "ct", "de", "fl", "ga",
		"hi", "id", "il", "in", "ia", "ks", "ky", "la", "me", "md",
		"ma", "mi", "mn", "ms", "mo", "mt", "ne", "nv", "nh", "nj",
		"nm", "ny", "nc", "nd", "oh", "ok", "or", "pa", "ri", "sc",
		"sd", "tn", "tx", "ut", "vt", "va", "wa", "wv", "wi", "wy",
		"dc", "pr", "gu", "vi", "as", "mp":
		return true
	default:
		return false
	}
}
