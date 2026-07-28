package geoip

import (
	"fmt"
	"net"
	"os"

	"log/slog"

	"github.com/oschwald/geoip2-golang"
	"github.com/oschwald/maxminddb-golang"
)

// GeoData contains enrichment data for an IP address
type GeoData struct {
	CountryCode   string
	City          string
	ContinentCode string
	ASN           uint32
	Organization  string
}

// Enricher handles GeoIP enrichment
type Enricher struct {
	cityDB    *geoip2.Reader
	asnDB     *geoip2.Reader
	ipinfoDB  *maxminddb.Reader // For IPInfo databases (raw maxminddb)
	useIPInfo bool              // Whether we're using IPInfo format
}

// NewEnricher creates a new GeoIP enricher
// Supports both MaxMind GeoIP2 and IPInfo databases (both use MaxMind format)
// Priority: IPInfo databases > MaxMind databases
// IPInfo typically provides a single combined database file (ipinfo_lite.mmdb)
func NewEnricher() (*Enricher, error) {
	var cityDBPath, asnDBPath string
	var useIPInfo bool

	// Try IPInfo single database file first (most common case)
	ipinfoDBPath := os.Getenv("IPINFO_DB")
	if ipinfoDBPath != "" {
		// IPInfo provides a single combined database file
		cityDBPath = ipinfoDBPath
		asnDBPath = ipinfoDBPath // Use same file for both
		useIPInfo = true
		slog.Info("Using IPInfo combined database", "path", ipinfoDBPath)
	} else {
		// Try separate IPInfo databases
		cityDBPath = os.Getenv("IPINFO_CITY_DB")
		asnDBPath = os.Getenv("IPINFO_ASN_DB")

		if cityDBPath != "" || asnDBPath != "" {
			useIPInfo = true
			// If only one is set, use it for both
			if cityDBPath == "" {
				cityDBPath = asnDBPath
			}
			if asnDBPath == "" {
				asnDBPath = cityDBPath
			}
			slog.Info("Using IPInfo databases", "city_db", cityDBPath, "asn_db", asnDBPath)
		} else {
			// Fallback to MaxMind GeoIP2 databases
			cityDBPath = os.Getenv("GEOIP_CITY_DB")
			if cityDBPath == "" {
				return nil, fmt.Errorf("no GeoIP database configured. Set IPINFO_DB, IPINFO_CITY_DB/IPINFO_ASN_DB, or GEOIP_CITY_DB environment variable")
			}

			asnDBPath = os.Getenv("GEOIP_ASN_DB")
			if asnDBPath == "" {
				return nil, fmt.Errorf("no ASN database configured. Set IPINFO_DB, IPINFO_ASN_DB, or GEOIP_ASN_DB environment variable")
			}
			slog.Info("Using MaxMind GeoIP2 databases", "city_db", cityDBPath, "asn_db", asnDBPath)
		}
	}

	if useIPInfo {
		// IPInfo databases need to be read using raw maxminddb
		// because they use a different database type identifier
		ipinfoDB, err := maxminddb.Open(cityDBPath)
		if err != nil {
			return nil, fmt.Errorf("failed to open IPInfo database: %w", err)
		}
		slog.Info("GeoIP databases loaded successfully", "type", "IPInfo")
		return &Enricher{
			ipinfoDB:  ipinfoDB,
			useIPInfo: true,
		}, nil
	}

	// Use geoip2 for MaxMind databases
	cityDB, err := geoip2.Open(cityDBPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open City database: %w", err)
	}

	// If using the same file for both, reuse the same reader
	var asnDB *geoip2.Reader
	if cityDBPath == asnDBPath {
		asnDB = cityDB // Reuse the same reader
	} else {
		asnDB, err = geoip2.Open(asnDBPath)
		if err != nil {
			cityDB.Close()
			return nil, fmt.Errorf("failed to open ASN database: %w", err)
		}
	}

	slog.Info("GeoIP databases loaded successfully", "type", "MaxMind GeoIP2")
	return &Enricher{
		cityDB:    cityDB,
		asnDB:     asnDB,
		useIPInfo: false,
	}, nil
}

// Enrich enriches an IP address with GeoIP data
func (e *Enricher) Enrich(ip net.IP) (*GeoData, error) {
	data := &GeoData{}

	if e.useIPInfo && e.ipinfoDB != nil {
		// IPInfo database format - read raw data
		// IPInfo lite database structure:
		// - country_code (string): "US"
		// - country (string): "United States"
		// - asn (string): "AS15169"
		// - as_name (string): "Google LLC"
		// - as_domain (string): "google.com"
		// - continent (string): "North America"
		// - continent_code (string): "NA"
		// Note: IPInfo lite database does not include city data
		var record map[string]interface{}
		err := e.ipinfoDB.Lookup(ip, &record)
		if err != nil {
			return data, nil // Return empty data on error, don't fail
		}

		// Extract country code (primary field)
		if countryCode, ok := record["country_code"].(string); ok && countryCode != "" {
			data.CountryCode = countryCode
		}

		// Extract continent code
		if continentCode, ok := record["continent_code"].(string); ok && continentCode != "" {
			data.ContinentCode = continentCode
		}

		// IPInfo lite database doesn't have city data
		// City field will remain empty for IPInfo databases

		// Extract ASN (format: "AS15169")
		if asnStr, ok := record["asn"].(string); ok && asnStr != "" {
			// ASN is in format "AS12345"
			var asnNum uint32
			if len(asnStr) >= 2 && asnStr[0:2] == "AS" {
				_, err := fmt.Sscanf(asnStr[2:], "%d", &asnNum)
				if err == nil {
					data.ASN = asnNum
				}
			} else {
				// Fallback: try parsing as number
				_, err := fmt.Sscanf(asnStr, "%d", &asnNum)
				if err == nil {
					data.ASN = asnNum
				}
			}
		}

		// Extract organization (as_name field in IPInfo)
		if org, ok := record["as_name"].(string); ok && org != "" {
			data.Organization = org
		}

		return data, nil
	}

	// MaxMind GeoIP2 format
	// Get city data
	cityRecord, err := e.cityDB.City(ip)
	if err == nil {
		if len(cityRecord.Country.IsoCode) > 0 {
			data.CountryCode = cityRecord.Country.IsoCode
		}
		if len(cityRecord.City.Names) > 0 {
			if name, ok := cityRecord.City.Names["en"]; ok {
				data.City = name
			}
		}
		// Extract continent code from MaxMind
		if len(cityRecord.Continent.Code) > 0 {
			data.ContinentCode = cityRecord.Continent.Code
		}
	}

	// Get ASN data
	asnRecord, err := e.asnDB.ASN(ip)
	if err == nil {
		data.ASN = uint32(asnRecord.AutonomousSystemNumber)
		if len(asnRecord.AutonomousSystemOrganization) > 0 {
			data.Organization = asnRecord.AutonomousSystemOrganization
		}
	}

	return data, nil
}

// Close closes the GeoIP databases
func (e *Enricher) Close() {
	if e.useIPInfo && e.ipinfoDB != nil {
		e.ipinfoDB.Close()
	} else {
		if e.cityDB != nil {
			e.cityDB.Close()
		}
		// Only close asnDB if it's different from cityDB (not the same file)
		if e.asnDB != nil && e.asnDB != e.cityDB {
			e.asnDB.Close()
		}
	}
	slog.Info("GeoIP databases closed")
}
