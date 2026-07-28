package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"log/slog"
	"os"

	"github.com/cakrawala/internal/db"
	"github.com/cakrawala/internal/models"
	"github.com/cakrawala/internal/query"
)

func main() {
	var (
		port = flag.String("port", "8080", "Port to listen on")
	)
	flag.Parse()

	// Setup logging
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	ctx := context.Background()

	// Initialize database
	dbPool, err := db.NewPool(ctx)
	if err != nil {
		slog.Error("Failed to create database pool", "error", err)
		os.Exit(1)
	}
	defer dbPool.Close()

	// Setup HTTP handlers
	http.HandleFunc("/search", handleSearch(dbPool))
	http.HandleFunc("/host/", handleHost(dbPool))
	http.HandleFunc("/domains", handleDomains(dbPool))
	http.HandleFunc("/domains/", handleDomainDetail(dbPool))
	http.HandleFunc("/health", handleHealth(dbPool))

	addr := ":" + *port
	slog.Info("Starting API server", "addr", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		slog.Error("Server failed", "error", err)
		os.Exit(1)
	}
}

func handleSearch(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		queryStr := r.URL.Query().Get("q")
		limitStr := r.URL.Query().Get("limit")
		offsetStr := r.URL.Query().Get("offset")

		limit := 100
		if limitStr != "" {
			if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 1000 {
				limit = l
			}
		}

		offset := 0
		if offsetStr != "" {
			if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 {
				offset = o
			}
		}

		// Parse query
		q, err := query.Parse(queryStr)
		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid query: %v", err), http.StatusBadRequest)
			return
		}

		ctx := context.Background()

		// Build SQL query
		baseSQL := `SELECT h.ip_address, s.port, s.protocol, s.software, s.version, 
					s.banner_raw, h.country_code, h.city, h.continent_code, h.asn, h.organization,
					s.first_seen, s.last_seen
					FROM services s
					JOIN hosts h ON s.host_id = h.host_id`

		whereClause, params := q.BuildSQL()
		if whereClause != "" {
			baseSQL += " WHERE " + whereClause
		}

		// Add ordering and pagination
		baseSQL += " ORDER BY s.last_seen DESC LIMIT $" + strconv.Itoa(len(params)+1) + " OFFSET $" + strconv.Itoa(len(params)+2)
		params = append(params, limit, offset)

		// Execute query
		rows, err := dbPool.Query(ctx, baseSQL, params...)
		if err != nil {
			slog.Error("Query failed", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		var results []models.ServiceResult
		for rows.Next() {
			var result models.ServiceResult
			var bannerRaw *string
			var countryCode *string
			var city *string
			var continentCode *string
			var asn *int64
			var organization *string

			err := rows.Scan(
				&result.IPAddress, &result.Port, &result.Protocol,
				&result.Software, &result.Version, &bannerRaw,
				&countryCode, &city, &continentCode, &asn, &organization,
				&result.FirstSeen, &result.LastSeen,
			)
			if err != nil {
				slog.Error("Scan failed", "error", err)
				continue
			}

			if bannerRaw != nil {
				result.BannerRaw = *bannerRaw
			}
			if countryCode != nil {
				result.CountryCode = *countryCode
			}
			if city != nil {
				result.City = *city
			}
			if continentCode != nil {
				result.ContinentCode = *continentCode
			}
			if asn != nil {
				result.ASN = *asn
			}
			if organization != nil {
				result.Organization = *organization
			}

			results = append(results, result)
		}

		// Get total count (for pagination info)
		countSQL := `SELECT COUNT(*) FROM services s JOIN hosts h ON s.host_id = h.host_id`
		if whereClause != "" {
			countSQL += " WHERE " + whereClause
		}
		countParams := params[:len(params)-2] // Remove limit and offset

		var total int
		if err := dbPool.QueryRow(ctx, countSQL, countParams...).Scan(&total); err != nil {
			slog.Error("Count query failed", "error", err)
			total = len(results)
		}

		// Return JSON response
		response := map[string]interface{}{
			"results": results,
			"total":   total,
			"limit":   limit,
			"offset":  offset,
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}
}

func handleHost(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Extract IP from path
		ip := r.URL.Path[len("/host/"):]
		if ip == "" {
			http.Error(w, "IP address required", http.StatusBadRequest)
			return
		}

		ctx := context.Background()

		// Get host details
		var host models.Host
		err := dbPool.QueryRow(ctx,
			`SELECT host_id, ip_address, country_code, city, asn, organization, first_seen, last_seen
			 FROM hosts WHERE ip_address = $1`,
			ip).Scan(
			&host.HostID, &host.IPAddress, &host.CountryCode,
			&host.City, &host.ASN, &host.Organization,
			&host.FirstSeen, &host.LastSeen,
		)
		if err != nil {
			http.Error(w, "Host not found", http.StatusNotFound)
			return
		}

		// Get services for this host
		rows, err := dbPool.Query(ctx,
			`SELECT service_id, host_id, port, protocol, banner_raw, software, version, first_seen, last_seen
			 FROM services WHERE host_id = $1 ORDER BY port`,
			host.HostID)
		if err != nil {
			slog.Error("Query failed", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		var services []models.Service
		for rows.Next() {
			var service models.Service
			var bannerRaw *string

			err := rows.Scan(
				&service.ServiceID, &service.HostID, &service.Port, &service.Protocol,
				&bannerRaw, &service.Software, &service.Version,
				&service.FirstSeen, &service.LastSeen,
			)
			if err != nil {
				slog.Error("Scan failed", "error", err)
				continue
			}

			if bannerRaw != nil {
				service.BannerRaw = *bannerRaw
			}

			services = append(services, service)
		}

		// Return JSON response
		response := models.HostDetail{
			Host:     host,
			Services: services,
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}
}

func handleHealth(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := dbPool.HealthCheck(ctx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			json.NewEncoder(w).Encode(map[string]string{
				"status": "unhealthy",
				"error":  err.Error(),
			})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"status": "healthy",
		})
	}
}

func handleDomains(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		limitStr := r.URL.Query().Get("limit")
		offsetStr := r.URL.Query().Get("offset")
		tldStr := r.URL.Query().Get("tld")

		limit := 100
		if limitStr != "" {
			if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 1000 {
				limit = l
			}
		}

		offset := 0
		if offsetStr != "" {
			if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 {
				offset = o
			}
		}

		ctx := context.Background()

		// Build query
		baseSQL := `SELECT bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen,
					COUNT(DISTINCT s.subdomain_id) as subdomain_count
					FROM base_domains bd
					LEFT JOIN subdomains s ON bd.base_domain_id = s.base_domain_id`

		params := []interface{}{}
		paramIndex := 1

		if tldStr != "" {
			baseSQL += fmt.Sprintf(" WHERE bd.tld = $%d", paramIndex)
			params = append(params, tldStr)
			paramIndex++
		}

		baseSQL += " GROUP BY bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen"
		baseSQL += " ORDER BY bd.last_seen DESC"
		baseSQL += fmt.Sprintf(" LIMIT $%d OFFSET $%d", paramIndex, paramIndex+1)
		params = append(params, limit, offset)

		rows, err := dbPool.Query(ctx, baseSQL, params...)
		if err != nil {
			slog.Error("Query failed", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		var domains []models.BaseDomain
		for rows.Next() {
			var domain models.BaseDomain
			err := rows.Scan(
				&domain.BaseDomainID, &domain.DomainName, &domain.TLD,
				&domain.FirstSeen, &domain.LastSeen, &domain.SubdomainCount,
			)
			if err != nil {
				slog.Error("Scan failed", "error", err)
				continue
			}
			domains = append(domains, domain)
		}

		// Get total count
		countSQL := "SELECT COUNT(*) FROM base_domains"
		countParams := []interface{}{}
		if tldStr != "" {
			countSQL += " WHERE tld = $1"
			countParams = append(countParams, tldStr)
		}
		var total int
		if err := dbPool.QueryRow(ctx, countSQL, countParams...).Scan(&total); err != nil {
			slog.Error("Count query failed", "error", err)
			total = len(domains)
		}

		response := map[string]interface{}{
			"domains": domains,
			"total":   total,
			"limit":   limit,
			"offset":  offset,
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}
}

func handleDomainDetail(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Extract domain from path: /domains/:domain or /domains/:domain/subdomains
		path := r.URL.Path[len("/domains/"):]
		parts := strings.Split(path, "/")
		domainName := parts[0]

		if domainName == "" {
			http.Error(w, "Domain name required", http.StatusBadRequest)
			return
		}

		ctx := context.Background()

		// Check if this is a request for subdomains only
		if len(parts) > 1 && parts[1] == "subdomains" {
			// Get subdomains for this base domain
			var baseDomainID int64
			err := dbPool.QueryRow(ctx,
				"SELECT base_domain_id FROM base_domains WHERE domain_name = $1",
				domainName).Scan(&baseDomainID)
			if err != nil {
				http.Error(w, "Base domain not found", http.StatusNotFound)
				return
			}

			rows, err := dbPool.Query(ctx,
				`SELECT s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name,
				 s.first_seen, s.last_seen, COUNT(DISTINCT dr.host_id) as ip_count
				 FROM subdomains s
				 LEFT JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id
				 WHERE s.base_domain_id = $1
				 GROUP BY s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name, s.first_seen, s.last_seen
				 ORDER BY s.last_seen DESC`,
				baseDomainID)
			if err != nil {
				slog.Error("Query failed", "error", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			defer rows.Close()

			var subdomains []models.Subdomain
			for rows.Next() {
				var subdomain models.Subdomain
				err := rows.Scan(
					&subdomain.SubdomainID, &subdomain.BaseDomainID,
					&subdomain.SubdomainName, &subdomain.FullDomainName,
					&subdomain.FirstSeen, &subdomain.LastSeen, &subdomain.IPCount,
				)
				if err != nil {
					slog.Error("Scan failed", "error", err)
					continue
				}
				subdomains = append(subdomains, subdomain)
			}

			response := map[string]interface{}{
				"base_domain": domainName,
				"subdomains":  subdomains,
				"count":       len(subdomains),
			}

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(response)
			return
		}

		// Get base domain with all subdomains
		var baseDomain models.BaseDomain
		err := dbPool.QueryRow(ctx,
			`SELECT bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen,
			 COUNT(DISTINCT s.subdomain_id) as subdomain_count
			 FROM base_domains bd
			 LEFT JOIN subdomains s ON bd.base_domain_id = s.base_domain_id
			 WHERE bd.domain_name = $1
			 GROUP BY bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen`,
			domainName).Scan(
			&baseDomain.BaseDomainID, &baseDomain.DomainName, &baseDomain.TLD,
			&baseDomain.FirstSeen, &baseDomain.LastSeen, &baseDomain.SubdomainCount,
		)
		if err != nil {
			http.Error(w, "Domain not found", http.StatusNotFound)
			return
		}

		// Get all subdomains
		rows, err := dbPool.Query(ctx,
			`SELECT s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name,
			 s.first_seen, s.last_seen, COUNT(DISTINCT dr.host_id) as ip_count
			 FROM subdomains s
			 LEFT JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id
			 WHERE s.base_domain_id = $1
			 GROUP BY s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name, s.first_seen, s.last_seen
			 ORDER BY s.last_seen DESC`,
			baseDomain.BaseDomainID)
		if err != nil {
			slog.Error("Query failed", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		var subdomains []models.Subdomain
		for rows.Next() {
			var subdomain models.Subdomain
			err := rows.Scan(
				&subdomain.SubdomainID, &subdomain.BaseDomainID,
				&subdomain.SubdomainName, &subdomain.FullDomainName,
				&subdomain.FirstSeen, &subdomain.LastSeen, &subdomain.IPCount,
			)
			if err != nil {
				slog.Error("Scan failed", "error", err)
				continue
			}
			subdomains = append(subdomains, subdomain)
		}

		response := models.BaseDomainWithSubdomains{
			BaseDomain: baseDomain,
			Subdomains: subdomains,
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}
}
