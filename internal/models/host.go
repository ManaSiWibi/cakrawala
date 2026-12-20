package models

import "time"

// Host represents a host/IP address
type Host struct {
	HostID        int64     `json:"host_id"`
	IPAddress     string    `json:"ip_address"`
	CountryCode   string    `json:"country_code,omitempty"`
	City          string    `json:"city,omitempty"`
	ContinentCode string    `json:"continent_code,omitempty"`
	ASN           int64     `json:"asn,omitempty"`
	Organization  string    `json:"organization,omitempty"`
	ASDomain      string    `json:"as_domain,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
}
