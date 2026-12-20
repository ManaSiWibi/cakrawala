package models

import (
	"encoding/json"
	"time"
)

// Service represents a service running on a host
type Service struct {
	ServiceID      int64           `json:"service_id"`
	HostID         int64           `json:"host_id"`
	Port           int             `json:"port"`
	Protocol       string          `json:"protocol"`
	BannerRaw      string          `json:"banner_raw,omitempty"`
	Software       string          `json:"software,omitempty"`
	Version        string          `json:"version,omitempty"`
	HTTPStatusCode *int            `json:"http_status_code,omitempty"`
	HTTPBodyRaw    string          `json:"http_body_raw,omitempty"`
	Certificate    string          `json:"certificate,omitempty"`
	Metadata       json.RawMessage `json:"metadata,omitempty"`
	FirstSeen      time.Time       `json:"first_seen"`
	LastSeen       time.Time       `json:"last_seen"`
}

// ServiceResult represents a service with host information for API responses
type ServiceResult struct {
	IPAddress      string          `json:"ip_address"`
	Port           int             `json:"port"`
	Protocol       string          `json:"protocol"`
	Software       string          `json:"software,omitempty"`
	Version        string          `json:"version,omitempty"`
	BannerRaw      string          `json:"banner_raw,omitempty"`
	HTTPStatusCode *int            `json:"http_status_code,omitempty"`
	HTTPBodyRaw    string          `json:"http_body_raw,omitempty"`
	Certificate    string          `json:"certificate,omitempty"`
	Metadata       json.RawMessage `json:"metadata,omitempty"`
	CountryCode    string          `json:"country_code,omitempty"`
	City           string          `json:"city,omitempty"`
	ContinentCode  string          `json:"continent_code,omitempty"`
	ASN            int64           `json:"asn,omitempty"`
	Organization   string          `json:"organization,omitempty"`
	ASDomain       string          `json:"as_domain,omitempty"`
	FirstSeen      time.Time       `json:"first_seen"`
	LastSeen       time.Time       `json:"last_seen"`
}
