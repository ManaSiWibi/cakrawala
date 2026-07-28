package models

import "time"

// Domain represents a domain name (legacy - kept for backward compatibility)
type Domain struct {
	DomainID   int64     `json:"domain_id"`
	DomainName string    `json:"domain_name"`
	FirstSeen  time.Time `json:"first_seen"`
}

// BaseDomain represents a root/base domain
type BaseDomain struct {
	BaseDomainID   int64     `json:"base_domain_id"`
	DomainName     string    `json:"domain_name"`
	TLD            string    `json:"tld,omitempty"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	SubdomainCount int       `json:"subdomain_count,omitempty"` // Computed field
}

// Subdomain represents a subdomain
type Subdomain struct {
	SubdomainID    int64     `json:"subdomain_id"`
	BaseDomainID   int64     `json:"base_domain_id"`
	SubdomainName  string    `json:"subdomain_name"`
	FullDomainName string    `json:"full_domain_name"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	IPCount        int       `json:"ip_count,omitempty"` // Computed field
}

// BaseDomainWithSubdomains represents a base domain with its subdomains
type BaseDomainWithSubdomains struct {
	BaseDomain BaseDomain  `json:"base_domain"`
	Subdomains []Subdomain `json:"subdomains"`
}

// HostDetail represents a host with all its services
type HostDetail struct {
	Host     Host      `json:"host"`
	Services []Service `json:"services"`
}
