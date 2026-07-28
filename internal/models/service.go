package models

import "time"

// Service represents a service running on a host
type Service struct {
	ServiceID int64     `json:"service_id"`
	HostID    int64     `json:"host_id"`
	Port      int       `json:"port"`
	Protocol  string    `json:"protocol"`
	BannerRaw string    `json:"banner_raw,omitempty"`
	Software  string    `json:"software,omitempty"`
	Version   string    `json:"version,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// ServiceResult represents a service with host information for API responses
type ServiceResult struct {
	IPAddress     string    `json:"ip_address"`
	Port          int       `json:"port"`
	Protocol      string    `json:"protocol"`
	Software      string    `json:"software,omitempty"`
	Version       string    `json:"version,omitempty"`
	BannerRaw     string    `json:"banner_raw,omitempty"`
	CountryCode   string    `json:"country_code,omitempty"`
	City          string    `json:"city,omitempty"`
	ContinentCode string    `json:"continent_code,omitempty"`
	ASN           int64     `json:"asn,omitempty"`
	Organization  string    `json:"organization,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
}
