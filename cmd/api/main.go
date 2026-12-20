package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"log/slog"

	"github.com/cakrawala/internal/adminjobs"
	"github.com/cakrawala/internal/db"
	"github.com/cakrawala/internal/models"
	"github.com/cakrawala/internal/query"
	"github.com/cakrawala/internal/webui"
	"github.com/jackc/pgx/v5"
)

const (
	defaultPort          = "8080"
	defaultBindHost      = "127.0.0.1"
	defaultRequestWindow = 10 * time.Second
	maxQueryLength       = 2048
	maxOffset            = 1_000_000
	defaultSearchLimit   = 100
	maxSearchLimit       = 1000
	defaultDomainLimit   = 100
	maxDomainLimit       = 1000
	defaultDetailLimit   = 1000
	maxDetailLimit       = 5000
	maxHostLimit         = 2000
)

var searchSortFields = map[string]string{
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

type apiConfig struct {
	bindAddr      string
	authToken     string
	maxConcurrent int
	ratePerMinute int
}

func main() {
	portDefault := envOrDefault("API_PORT", defaultPort)
	port := flag.String("port", portDefault, "Port to listen on")
	addrDefault := strings.TrimSpace(os.Getenv("API_BIND_ADDR"))
	bindHost := envOrDefault("API_BIND_HOST", defaultBindHost)
	flag.Parse()
	addr := addrDefault
	if addr == "" {
		addr = net.JoinHostPort(bindHost, *port)
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	cfg := loadAPIConfig(addr)
	dbPool, err := db.NewPool(context.Background())
	if err != nil {
		// Wrapped database errors may contain a DSN and credentials.
		slog.Error("failed to initialize database connection pool")
		os.Exit(1)
	}
	adminToken := strings.TrimSpace(os.Getenv("ADMIN_TOKEN"))
	var adminManager *adminjobs.Manager
	if adminToken != "" {
		adminManager = adminjobs.NewManager(adminjobs.ConfigFromEnv(), adminjobs.NewPGStore(dbPool))
		if err := adminManager.Recover(context.Background()); err != nil {
			slog.Error("failed to recover stale admin jobs")
			os.Exit(1)
		}
	}
	defer func() {
		if adminManager != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			adminManager.Shutdown(ctx)
		}
		dbPool.Close()
	}()

	mux := http.NewServeMux()
	limiter := newRequestLimiter(cfg.ratePerMinute)
	concurrency := make(chan struct{}, cfg.maxConcurrent)
	data := func(h http.HandlerFunc) http.Handler { return dataMiddleware(h, cfg, limiter, concurrency) }
	mux.Handle("/search", data(handleSearch(dbPool)))
	mux.Handle("/stats", data(handleStats(dbPool)))
	mux.Handle("/resolver-coverage", data(handleResolverCoverage(dbPool)))
	mux.Handle("/resolver-providers", data(handleResolverProviders(dbPool)))
	mux.Handle("/host/", data(handleHost(dbPool)))
	mux.Handle("/domains", data(handleDomains(dbPool)))
	mux.Handle("/domains/", data(handleDomainDetail(dbPool)))
	mux.HandleFunc("/health", handleHealth(dbPool))
	mux.Handle("/admin/", adminjobs.NewHandler(adminManager, adminToken))
	mux.Handle("/", webui.Handler(os.Getenv("WEBUI_DIR")))

	listenAddresses := strings.TrimSpace(os.Getenv("API_BIND_ADDRS"))
	if listenAddresses == "" {
		listenAddresses = cfg.bindAddr
	}
	addresses := strings.Split(listenAddresses, ",")
	listeners := make([]net.Listener, 0, len(addresses))
	for i := range addresses {
		addresses[i] = strings.TrimSpace(addresses[i])
		if addresses[i] == "" {
			for _, listener := range listeners {
				_ = listener.Close()
			}
			slog.Error("empty API listener address")
			os.Exit(1)
		}
		listener, err := net.Listen("tcp", addresses[i])
		if err != nil {
			for _, opened := range listeners {
				_ = opened.Close()
			}
			slog.Error("failed to bind API listener", "addr", addresses[i])
			os.Exit(1)
		}
		listeners = append(listeners, listener)
	}

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	slog.Info("starting API server", "addrs", strings.Join(addresses, ","))
	serveErrors := make(chan error, len(listeners))
	for _, listener := range listeners {
		go func(listener net.Listener) {
			serveErrors <- server.Serve(listener)
		}(listener)
	}

	shutdownSignals := make(chan os.Signal, 1)
	signal.Notify(shutdownSignals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(shutdownSignals)
	select {
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = server.Close()
			slog.Error("API server stopped")
			os.Exit(1)
		}
	case sig := <-shutdownSignals:
		slog.Info("shutting down API server", "signal", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			slog.Error("API server shutdown timed out")
			_ = server.Close()
		}
	}
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func envPositiveInt(name string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func loadAPIConfig(bindAddr string) apiConfig {
	token := strings.TrimSpace(os.Getenv("API_AUTH_TOKEN"))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("API_TOKEN"))
	}
	return apiConfig{bindAddr: bindAddr, authToken: token, maxConcurrent: envPositiveInt("API_MAX_CONCURRENT", 64), ratePerMinute: envPositiveInt("API_RATE_LIMIT", 120)}
}

type requestLimiter struct {
	mu            sync.Mutex
	limit         int
	windowStarted time.Time
	count         int
}

func newRequestLimiter(limit int) *requestLimiter {
	return &requestLimiter{limit: limit, windowStarted: time.Now()}
}

func (l *requestLimiter) allow(now time.Time) bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.windowStarted) >= time.Minute {
		l.windowStarted = now
		l.count = 0
	}
	if l.count >= l.limit {
		return false
	}
	l.count++
	return true
}

func dataMiddleware(next http.Handler, cfg apiConfig, limiter *requestLimiter, concurrency chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.authToken != "" && !validAPIToken(r, cfg.authToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if !limiter.allow(time.Now()) {
			http.Error(w, "Too many requests", http.StatusTooManyRequests)
			return
		}
		select {
		case concurrency <- struct{}{}:
			defer func() { <-concurrency }()
		case <-r.Context().Done():
			return
		default:
			http.Error(w, "Server busy", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func validAPIToken(r *http.Request, expected string) bool {
	provided := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(provided) >= len("Bearer ") && strings.EqualFold(provided[:len("Bearer ")], "Bearer ") {
		provided = strings.TrimSpace(provided[len("Bearer "):])
	}
	if provided == "" {
		provided = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func requestContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), defaultRequestWindow)
}

func parsePagination(r *http.Request, defaultLimit, maximumLimit int) (int, int, error) {
	limit := defaultLimit
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > maximumLimit {
			return 0, 0, fmt.Errorf("limit must be between 1 and %d", maximumLimit)
		}
		limit = parsed
	}
	offset := 0
	if value := r.URL.Query().Get("offset"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 || parsed > maxOffset {
			return 0, 0, fmt.Errorf("offset must be between 0 and %d", maxOffset)
		}
		offset = parsed
	}
	return limit, offset, nil
}

func includeTotal(r *http.Request) (bool, error) {
	value := r.URL.Query().Get("include_total")
	if value == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("include_total must be true or false")
	}
	return parsed, nil
}

func writeJSON(w http.ResponseWriter, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func writeJSONStatus(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func parseSearchSort(sortValue, orderValue string) (string, string, error) {
	sortField := strings.ToLower(strings.TrimSpace(sortValue))
	if sortField == "" {
		sortField = "last_seen"
	}
	sortExpression, ok := searchSortFields[sortField]
	if !ok {
		return "", "", fmt.Errorf("invalid sort field")
	}

	direction := strings.ToLower(strings.TrimSpace(orderValue))
	if direction == "" {
		direction = "desc"
	}
	if direction != "asc" && direction != "desc" {
		return "", "", fmt.Errorf("invalid sort order")
	}
	return sortExpression, strings.ToUpper(direction), nil
}

func handleSearch(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		queryStr := r.URL.Query().Get("q")
		if len(queryStr) > maxQueryLength {
			http.Error(w, "Query is too long", http.StatusRequestURITooLong)
			return
		}
		limit, offset, err := parsePagination(r, defaultSearchLimit, maxSearchLimit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		wantTotal, err := includeTotal(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sortExpression, sortDirection, err := parseSearchSort(r.URL.Query().Get("sort"), r.URL.Query().Get("order"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q, err := query.Parse(queryStr)
		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid query: %v", err), http.StatusBadRequest)
			return
		}
		ctx, cancel := requestContext(r)
		defer cancel()
		baseSQL := `SELECT host(h.ip_address), s.port, s.protocol, s.software, s.version, s.banner_raw,
			s.http_status_code, s.http_body_raw, s.certificate, s.metadata,
			h.country_code, h.city, h.continent_code, h.asn, a.organization, a.as_domain,
			s.first_seen, s.last_seen FROM services s JOIN hosts h ON s.host_id = h.host_id
			LEFT JOIN asns a ON a.asn = h.asn WHERE s.inactive_at IS NULL`
		whereClause, filterParams := q.BuildSQL()
		if whereClause != "" {
			baseSQL += " AND " + whereClause
		}
		params := append([]interface{}{}, filterParams...)
		baseSQL += fmt.Sprintf(" ORDER BY %s %s NULLS LAST, s.service_id %s LIMIT $%d OFFSET $%d", sortExpression, sortDirection, sortDirection, len(params)+1, len(params)+2)
		params = append(params, limit+1, offset)
		rows, err := dbPool.Query(ctx, baseSQL, params...)
		if err != nil {
			slog.Error("search query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		results := make([]models.ServiceResult, 0, limit)
		for rows.Next() {
			var result models.ServiceResult
			var bannerRaw, software, version, httpBodyRaw, certificate, countryCode, city, continentCode, organization, asDomain *string
			var metadata []byte
			var asn *int64
			if err := rows.Scan(&result.IPAddress, &result.Port, &result.Protocol, &software, &version, &bannerRaw,
				&result.HTTPStatusCode, &httpBodyRaw, &certificate, &metadata,
				&countryCode, &city, &continentCode, &asn, &organization, &asDomain,
				&result.FirstSeen, &result.LastSeen); err != nil {
				slog.Error("search row scan failed", "error", err)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			if software != nil {
				result.Software = *software
			}
			if version != nil {
				result.Version = *version
			}
			if bannerRaw != nil {
				result.BannerRaw = *bannerRaw
			}
			if httpBodyRaw != nil {
				result.HTTPBodyRaw = *httpBodyRaw
			}
			if certificate != nil {
				result.Certificate = *certificate
			}
			if len(metadata) > 0 {
				result.Metadata = metadata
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
			if asDomain != nil {
				result.ASDomain = *asDomain
			}
			results = append(results, result)
		}
		if err := rows.Err(); err != nil {
			slog.Error("search rows failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		hasMore := len(results) > limit
		if hasMore {
			results = results[:limit]
		}
		response := map[string]interface{}{"results": results, "total": nil, "limit": limit, "offset": offset, "has_more": hasMore}
		if wantTotal {
			countSQL := `SELECT COUNT(*) FROM services s JOIN hosts h ON s.host_id = h.host_id LEFT JOIN asns a ON a.asn = h.asn WHERE s.inactive_at IS NULL`
			if whereClause != "" {
				countSQL += " AND " + whereClause
			}
			var total int
			if err := dbPool.QueryRow(ctx, countSQL, filterParams...).Scan(&total); err != nil {
				slog.Error("search count query failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			response["total"] = total
		}
		writeJSON(w, response)
	}
}

type statsBucket struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

type statsResponse struct {
	TotalServices        int64         `json:"total_services"`
	TotalHosts           int64         `json:"total_hosts"`
	TotalDomains         int64         `json:"total_domains"`
	ServicesByPort       []statsBucket `json:"services_by_port"`
	TopSoftware          []statsBucket `json:"top_software"`
	ServicesByCountry    []statsBucket `json:"services_by_country"`
	ObservationsOverTime []statsBucket `json:"observations_over_time"`
}

const resolverCoverageWindowDays = 30

type resolverCoverageRow struct {
	TLD      string `json:"tld"`
	Country  string `json:"country"`
	Checked  int64  `json:"checked"`
	Resolved int64  `json:"resolved"`
	A        int64  `json:"a"`
	AAAA     int64  `json:"aaaa"`
	MX       int64  `json:"mx"`
	NS       int64  `json:"ns"`
	TXT      int64  `json:"txt"`
	CNAME    int64  `json:"cname"`
}

type resolverCoverageResponse struct {
	WindowDays int                   `json:"window_days"`
	Rows       []resolverCoverageRow `json:"rows"`
}

// resolverProvidersPerTLD caps rows per TLD; counts for a provider outside a TLD's top
// list are omitted, so cross-TLD totals for small providers are lower bounds.
const resolverProvidersPerTLD = 15

// resolverProviderCountriesPerRow caps the IP-location list kept for each provider and TLD.
const resolverProviderCountriesPerRow = 5

type resolverProviderCountry struct {
	Country string `json:"country"`
	Domains int64  `json:"domains"`
}

type resolverProviderRow struct {
	TLD          string                    `json:"tld"`
	Provider     string                    `json:"provider"`
	Organization string                    `json:"organization"`
	ASNs         []int64                   `json:"asns"`
	Countries    []resolverProviderCountry `json:"countries"`
	Hosting      int64                     `json:"hosting"`
	DNS          int64                     `json:"dns"`
	Mail         int64                     `json:"mail"`
}

type resolverProvidersResponse struct {
	WindowDays int                   `json:"window_days"`
	Rows       []resolverProviderRow `json:"rows"`
}

func handleResolverProviders(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := requestContext(r)
		defer cancel()

		const providersSQL = `WITH rec AS MATERIALIZED (
				SELECT b.tld,
					COALESCE(NULLIF(a.as_domain, ''), NULLIF(a.organization, ''), 'AS' || a.asn) AS provider,
					a.asn, COALESCE(a.organization, '') AS organization,
					h.country_code, d.subdomain_id, d.record_type
				FROM subdomains s
				JOIN base_domains b ON b.base_domain_id = s.base_domain_id
				JOIN dns_records d ON d.subdomain_id = s.subdomain_id
					AND d.inactive_at IS NULL AND d.record_type IN ('A', 'AAAA', 'NS', 'MX')
				JOIN hosts h ON h.host_id = d.host_id
				JOIN asns a ON a.asn = h.asn
				WHERE s.last_resolution_at >= NOW() - INTERVAL '30 days'
			), prov AS (
				SELECT tld, provider, MAX(organization) AS organization, ARRAY_AGG(DISTINCT asn ORDER BY asn) AS asns,
					COUNT(DISTINCT subdomain_id) FILTER (WHERE record_type IN ('A', 'AAAA')) AS hosting,
					COUNT(DISTINCT subdomain_id) FILTER (WHERE record_type = 'NS') AS dns,
					COUNT(DISTINCT subdomain_id) FILTER (WHERE record_type = 'MX') AS mail
				FROM rec
				GROUP BY tld, provider
			), ranked AS (
				SELECT *, ROW_NUMBER() OVER (PARTITION BY tld ORDER BY hosting + dns + mail DESC, provider) AS rn
				FROM prov
			), loc AS (
				SELECT r.tld, r.provider, r.country_code, COUNT(DISTINCT r.subdomain_id) AS n,
					ROW_NUMBER() OVER (PARTITION BY r.tld, r.provider
						ORDER BY COUNT(DISTINCT r.subdomain_id) DESC, r.country_code) AS lrn
				FROM rec r
				JOIN ranked k ON k.tld = r.tld AND k.provider = r.provider AND k.rn <= $1
				WHERE r.country_code IS NOT NULL
				GROUP BY r.tld, r.provider, r.country_code
			)
			SELECT k.tld, k.provider, k.organization, k.asns,
				COALESCE(jsonb_agg(jsonb_build_object('country', l.country_code, 'domains', l.n) ORDER BY l.lrn)
					FILTER (WHERE l.country_code IS NOT NULL), '[]'::jsonb) AS countries,
				k.hosting, k.dns, k.mail
			FROM ranked k
			LEFT JOIN loc l ON l.tld = k.tld AND l.provider = k.provider AND l.lrn <= $2
			WHERE k.rn <= $1
			GROUP BY k.tld, k.provider, k.organization, k.asns, k.hosting, k.dns, k.mail, k.rn
			ORDER BY k.tld, k.rn`
		rows, err := dbPool.Query(ctx, providersSQL, resolverProvidersPerTLD, resolverProviderCountriesPerRow)
		if err != nil {
			slog.Error("resolver providers query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		response := resolverProvidersResponse{WindowDays: resolverCoverageWindowDays, Rows: make([]resolverProviderRow, 0, 256)}
		for rows.Next() {
			var row resolverProviderRow
			if err := rows.Scan(&row.TLD, &row.Provider, &row.Organization, &row.ASNs, &row.Countries, &row.Hosting, &row.DNS, &row.Mail); err != nil {
				slog.Error("resolver providers row scan failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			response.Rows = append(response.Rows, row)
		}
		if err := rows.Err(); err != nil {
			slog.Error("resolver providers rows failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, response)
	}
}

func resolverCountryCode(tld string) string {
	tld = strings.ToLower(tld)
	if len(tld) == 2 {
		for _, c := range tld {
			if c < 'a' || c > 'z' {
				return ""
			}
		}
		return strings.ToUpper(tld)
	}
	if len(tld) < 3 || tld[len(tld)-3] != '.' {
		return ""
	}
	country := tld[len(tld)-2:]
	for _, c := range country {
		if c < 'a' || c > 'z' {
			return ""
		}
	}
	return strings.ToUpper(country)
}

func handleResolverCoverage(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := requestContext(r)
		defer cancel()

		const coverageSQL = `WITH recent AS MATERIALIZED (
				SELECT s.subdomain_id, b.tld, s.last_resolution_success
				FROM subdomains s
				JOIN base_domains b ON b.base_domain_id = s.base_domain_id
				WHERE s.last_resolution_at >= NOW() - INTERVAL '30 days'
			), dns AS (
				SELECT d.subdomain_id,
					BOOL_OR(d.record_type = 'A') AS has_a,
					BOOL_OR(d.record_type = 'AAAA') AS has_aaaa,
					BOOL_OR(d.record_type = 'MX') AS has_mx,
					BOOL_OR(d.record_type = 'NS') AS has_ns,
					BOOL_OR(d.record_type = 'TXT') AS has_txt,
					BOOL_OR(d.record_type = 'CNAME') AS has_cname
				FROM dns_records d
				JOIN recent r ON r.subdomain_id = d.subdomain_id
				WHERE d.inactive_at IS NULL
				GROUP BY d.subdomain_id
			)
			SELECT r.tld,
				COUNT(*) AS checked,
				COUNT(*) FILTER (WHERE r.last_resolution_success) AS resolved,
				COUNT(*) FILTER (WHERE COALESCE(d.has_a, FALSE)) AS a,
				COUNT(*) FILTER (WHERE COALESCE(d.has_aaaa, FALSE)) AS aaaa,
				COUNT(*) FILTER (WHERE COALESCE(d.has_mx, FALSE)) AS mx,
				COUNT(*) FILTER (WHERE COALESCE(d.has_ns, FALSE)) AS ns,
				COUNT(*) FILTER (WHERE COALESCE(d.has_txt, FALSE)) AS txt,
				COUNT(*) FILTER (WHERE COALESCE(d.has_cname, FALSE)) AS cname
			FROM recent r
			LEFT JOIN dns d ON d.subdomain_id = r.subdomain_id
			GROUP BY r.tld
			ORDER BY checked DESC, r.tld
			LIMIT 100`
		rows, err := dbPool.Query(ctx, coverageSQL)
		if err != nil {
			slog.Error("resolver coverage query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		response := resolverCoverageResponse{WindowDays: resolverCoverageWindowDays, Rows: make([]resolverCoverageRow, 0, 32)}
		for rows.Next() {
			var row resolverCoverageRow
			if err := rows.Scan(&row.TLD, &row.Checked, &row.Resolved, &row.A, &row.AAAA, &row.MX, &row.NS, &row.TXT, &row.CNAME); err != nil {
				slog.Error("resolver coverage row scan failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			row.Country = resolverCountryCode(row.TLD)
			response.Rows = append(response.Rows, row)
		}
		if err := rows.Err(); err != nil {
			slog.Error("resolver coverage rows failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, response)
	}
}

func handleStats(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		queryStr := r.URL.Query().Get("q")
		if len(queryStr) > maxQueryLength {
			http.Error(w, "Query is too long", http.StatusBadRequest)
			return
		}
		q, err := query.Parse(queryStr)
		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid query: %v", err), http.StatusBadRequest)
			return
		}
		whereClause, filterParams := q.BuildSQL()
		baseFilter := "s.inactive_at IS NULL"
		if whereClause != "" {
			baseFilter += " AND " + whereClause
		}

		ctx, cancel := requestContext(r)
		defer cancel()
		response := statsResponse{}
		totalsSQL := `SELECT COUNT(*), COUNT(DISTINCT s.host_id)
			FROM services s JOIN hosts h ON s.host_id = h.host_id
			WHERE ` + baseFilter
		if err := dbPool.QueryRow(ctx, totalsSQL, filterParams...).Scan(&response.TotalServices, &response.TotalHosts); err != nil {
			slog.Error("stats totals query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		if err := dbPool.QueryRow(ctx, "SELECT COUNT(*) FROM base_domains").Scan(&response.TotalDomains); err != nil {
			slog.Error("stats domains query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		bucketQueries := []struct {
			name string
			sql  string
			dst  *[]statsBucket
		}{
			{
				name: "ports",
				sql: `SELECT s.port::text AS label, COUNT(*) AS count
					FROM services s JOIN hosts h ON s.host_id = h.host_id
					WHERE ` + baseFilter + `
					GROUP BY s.port
					ORDER BY count DESC, label ASC
					LIMIT 8`,
				dst: &response.ServicesByPort,
			},
			{
				name: "software",
				sql: `SELECT s.software AS label, COUNT(*) AS count
					FROM services s JOIN hosts h ON s.host_id = h.host_id
					WHERE ` + baseFilter + ` AND NULLIF(BTRIM(s.software), '') IS NOT NULL
					GROUP BY s.software
					ORDER BY count DESC, label ASC
					LIMIT 8`,
				dst: &response.TopSoftware,
			},
			{
				name: "countries",
				sql: `SELECT BTRIM(h.country_code) AS label, COUNT(*) AS count
					FROM services s JOIN hosts h ON s.host_id = h.host_id
					WHERE ` + baseFilter + ` AND NULLIF(BTRIM(h.country_code), '') IS NOT NULL
					GROUP BY BTRIM(h.country_code)
					ORDER BY count DESC, label ASC
					LIMIT 8`,
				dst: &response.ServicesByCountry,
			},
		}
		for _, bucket := range bucketQueries {
			values, err := queryStatsBuckets(ctx, dbPool, bucket.sql, filterParams...)
			if err != nil {
				slog.Error("stats bucket query failed", "bucket", bucket.name)
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			*bucket.dst = values
		}

		observationSQL := `WITH days AS (
				SELECT generate_series(
					(NOW() AT TIME ZONE 'UTC')::date - 13,
					(NOW() AT TIME ZONE 'UTC')::date,
					INTERVAL '1 day'
				)::date AS day
			), filtered AS (
				SELECT s.service_id, s.first_seen
				FROM services s JOIN hosts h ON s.host_id = h.host_id
				WHERE ` + baseFilter + `
					AND s.first_seen >= ((NOW() AT TIME ZONE 'UTC')::date - 13)::timestamp AT TIME ZONE 'UTC'
					AND s.first_seen < ((NOW() AT TIME ZONE 'UTC')::date + 1)::timestamp AT TIME ZONE 'UTC'
			)
			SELECT TO_CHAR(days.day, 'YYYY-MM-DD') AS label, COUNT(filtered.service_id) AS count
			FROM days LEFT JOIN filtered
				ON filtered.first_seen >= days.day::timestamp AT TIME ZONE 'UTC'
				AND filtered.first_seen < (days.day + 1)::timestamp AT TIME ZONE 'UTC'
			GROUP BY days.day
			ORDER BY days.day`
		response.ObservationsOverTime, err = queryStatsBuckets(ctx, dbPool, observationSQL, filterParams...)
		if err != nil {
			slog.Error("stats observations query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, response)
	}
}

func queryStatsBuckets(ctx context.Context, dbPool *db.Pool, sql string, params ...interface{}) ([]statsBucket, error) {
	rows, err := dbPool.Query(ctx, sql, params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	buckets := make([]statsBucket, 0, 14)
	for rows.Next() {
		var bucket statsBucket
		if err := rows.Scan(&bucket.Label, &bucket.Count); err != nil {
			return nil, err
		}
		buckets = append(buckets, bucket)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return buckets, nil
}

func handleHost(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ip := strings.TrimPrefix(r.URL.Path, "/host/")
		if ip == "" {
			http.Error(w, "IP address required", http.StatusBadRequest)
			return
		}
		parsedIP, err := netip.ParseAddr(ip)
		if err != nil {
			http.Error(w, "Invalid IP address", http.StatusBadRequest)
			return
		}
		limit, offset, err := parsePagination(r, maxHostLimit, maxHostLimit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ctx, cancel := requestContext(r)
		defer cancel()
		var host models.Host
		var countryCode, city, continentCode, organization, asDomain *string
		var asn *int64
		err = dbPool.QueryRow(ctx, `SELECT h.host_id, host(h.ip_address), h.country_code, h.city, h.continent_code, h.asn, a.organization, a.as_domain, h.first_seen, h.last_seen FROM hosts h LEFT JOIN asns a ON a.asn = h.asn WHERE h.ip_address = $1`, parsedIP.String()).Scan(&host.HostID, &host.IPAddress, &countryCode, &city, &continentCode, &asn, &organization, &asDomain, &host.FirstSeen, &host.LastSeen)
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, "Host not found", http.StatusNotFound)
			return
		}
		if err != nil {
			slog.Error("host query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		if countryCode != nil {
			host.CountryCode = *countryCode
		}
		if city != nil {
			host.City = *city
		}
		if continentCode != nil {
			host.ContinentCode = *continentCode
		}
		if asn != nil {
			host.ASN = *asn
		}
		if organization != nil {
			host.Organization = *organization
		}
		if asDomain != nil {
			host.ASDomain = *asDomain
		}
		rows, err := dbPool.Query(ctx, `SELECT service_id, host_id, port, protocol, banner_raw, software, version,
			http_status_code, http_body_raw, certificate, metadata, first_seen, last_seen
			FROM services WHERE host_id = $1 AND inactive_at IS NULL
			ORDER BY port ASC, service_id ASC LIMIT $2 OFFSET $3`, host.HostID, limit+1, offset)
		if err != nil {
			slog.Error("host services query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		services := make([]models.Service, 0, limit)
		for rows.Next() {
			var service models.Service
			var bannerRaw, software, version, httpBodyRaw, certificate *string
			var metadata []byte
			if err := rows.Scan(&service.ServiceID, &service.HostID, &service.Port, &service.Protocol, &bannerRaw, &software, &version,
				&service.HTTPStatusCode, &httpBodyRaw, &certificate, &metadata, &service.FirstSeen, &service.LastSeen); err != nil {
				slog.Error("host service row scan failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			if bannerRaw != nil {
				service.BannerRaw = *bannerRaw
			}
			if software != nil {
				service.Software = *software
			}
			if version != nil {
				service.Version = *version
			}
			if httpBodyRaw != nil {
				service.HTTPBodyRaw = *httpBodyRaw
			}
			if certificate != nil {
				service.Certificate = *certificate
			}
			if len(metadata) > 0 {
				service.Metadata = metadata
			}
			services = append(services, service)
		}
		if err := rows.Err(); err != nil {
			slog.Error("host service rows failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		hasMore := len(services) > limit
		if hasMore {
			services = services[:limit]
		}
		writeJSON(w, models.HostDetail{Host: host, Services: services, Limit: limit, Offset: offset, HasMore: hasMore})
	}
}

func handleHealth(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := dbPool.HealthCheck(ctx); err != nil {
			writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"status": "unhealthy"})
			return
		}
		writeJSON(w, map[string]string{"status": "healthy"})
	}
}

func handleDomains(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limit, offset, err := parsePagination(r, defaultDomainLimit, maxDomainLimit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		wantTotal, err := includeTotal(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tld := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("tld")))
		if len(tld) > 253 {
			http.Error(w, "tld is too long", http.StatusBadRequest)
			return
		}
		ctx, cancel := requestContext(r)
		defer cancel()
		baseSQL := `SELECT bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen, COUNT(DISTINCT s.subdomain_id) AS subdomain_count FROM base_domains bd LEFT JOIN subdomains s ON bd.base_domain_id = s.base_domain_id`
		filterParams := make([]interface{}, 0, 1)
		if tld != "" {
			baseSQL += " WHERE bd.tld = $1"
			filterParams = append(filterParams, tld)
		}
		baseSQL += " GROUP BY bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen"
		baseSQL += fmt.Sprintf(" ORDER BY bd.last_seen DESC NULLS LAST, bd.base_domain_id DESC LIMIT $%d OFFSET $%d", len(filterParams)+1, len(filterParams)+2)
		params := append(append([]interface{}{}, filterParams...), limit+1, offset)
		rows, err := dbPool.Query(ctx, baseSQL, params...)
		if err != nil {
			slog.Error("domains query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		domains := make([]models.BaseDomain, 0, limit)
		for rows.Next() {
			var domain models.BaseDomain
			if err := rows.Scan(&domain.BaseDomainID, &domain.DomainName, &domain.TLD, &domain.FirstSeen, &domain.LastSeen, &domain.SubdomainCount); err != nil {
				slog.Error("domain row scan failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			domains = append(domains, domain)
		}
		if err := rows.Err(); err != nil {
			slog.Error("domain rows failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		hasMore := len(domains) > limit
		if hasMore {
			domains = domains[:limit]
		}
		response := map[string]interface{}{"domains": domains, "total": nil, "limit": limit, "offset": offset, "has_more": hasMore}
		if wantTotal {
			countSQL := "SELECT COUNT(*) FROM base_domains"
			countParams := make([]interface{}, 0, 1)
			if tld != "" {
				countSQL += " WHERE tld = $1"
				countParams = append(countParams, tld)
			}
			var total int
			if err := dbPool.QueryRow(ctx, countSQL, countParams...).Scan(&total); err != nil {
				slog.Error("domain count query failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			response["total"] = total
		}
		writeJSON(w, response)
	}
}

func canonicalDomainPath(path string) (string, []string, error) {
	relative := strings.TrimPrefix(path, "/domains/")
	parts := strings.Split(relative, "/")
	if len(parts) == 0 || parts[0] == "" {
		return "", nil, fmt.Errorf("domain name required")
	}
	domainName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[0]), "."))
	if len(domainName) == 0 || len(domainName) > 253 {
		return "", nil, fmt.Errorf("invalid domain name")
	}
	return domainName, parts, nil
}

func handleDomainDetail(dbPool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		domainName, parts, err := canonicalDomainPath(r.URL.Path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		limit, offset, err := parsePagination(r, defaultDetailLimit, maxDetailLimit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		wantTotal, err := includeTotal(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ctx, cancel := requestContext(r)
		defer cancel()
		if len(parts) > 1 && parts[1] == "subdomains" {
			if len(parts) != 2 {
				http.Error(w, "Invalid domain path", http.StatusNotFound)
				return
			}
			var baseDomainID int64
			err := dbPool.QueryRow(ctx, "SELECT base_domain_id FROM base_domains WHERE domain_name = $1", domainName).Scan(&baseDomainID)
			if errors.Is(err, pgx.ErrNoRows) {
				http.Error(w, "Base domain not found", http.StatusNotFound)
				return
			}
			if err != nil {
				slog.Error("base domain lookup failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			rows, err := dbPool.Query(ctx, `SELECT s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name, s.first_seen, s.last_seen, COUNT(DISTINCT dr.host_id) FILTER (WHERE dr.inactive_at IS NULL) AS ip_count FROM subdomains s LEFT JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id WHERE s.base_domain_id = $1 GROUP BY s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name, s.first_seen, s.last_seen ORDER BY s.last_seen DESC NULLS LAST, s.subdomain_id DESC LIMIT $2 OFFSET $3`, baseDomainID, limit+1, offset)
			if err != nil {
				slog.Error("subdomain query failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			defer rows.Close()
			subdomains := make([]models.Subdomain, 0, limit)
			for rows.Next() {
				var subdomain models.Subdomain
				if err := rows.Scan(&subdomain.SubdomainID, &subdomain.BaseDomainID, &subdomain.SubdomainName, &subdomain.FullDomainName, &subdomain.FirstSeen, &subdomain.LastSeen, &subdomain.IPCount); err != nil {
					slog.Error("subdomain row scan failed")
					http.Error(w, "Internal server error", http.StatusInternalServerError)
					return
				}
				subdomains = append(subdomains, subdomain)
			}
			if err := rows.Err(); err != nil {
				slog.Error("subdomain rows failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			hasMore := len(subdomains) > limit
			if hasMore {
				subdomains = subdomains[:limit]
			}
			response := map[string]interface{}{"base_domain": domainName, "subdomains": subdomains, "count": len(subdomains), "total": nil, "limit": limit, "offset": offset, "has_more": hasMore}
			if wantTotal {
				var total int
				if err := dbPool.QueryRow(ctx, "SELECT COUNT(*) FROM subdomains WHERE base_domain_id = $1", baseDomainID).Scan(&total); err != nil {
					slog.Error("subdomain count query failed")
					http.Error(w, "Internal server error", http.StatusInternalServerError)
					return
				}
				response["total"] = total
			}
			writeJSON(w, response)
			return
		}
		if len(parts) != 1 {
			http.Error(w, "Invalid domain path", http.StatusNotFound)
			return
		}
		var baseDomain models.BaseDomain
		err = dbPool.QueryRow(ctx, `SELECT bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen, COUNT(DISTINCT s.subdomain_id) AS subdomain_count FROM base_domains bd LEFT JOIN subdomains s ON bd.base_domain_id = s.base_domain_id WHERE bd.domain_name = $1 GROUP BY bd.base_domain_id, bd.domain_name, bd.tld, bd.first_seen, bd.last_seen`, domainName).Scan(&baseDomain.BaseDomainID, &baseDomain.DomainName, &baseDomain.TLD, &baseDomain.FirstSeen, &baseDomain.LastSeen, &baseDomain.SubdomainCount)
		if errors.Is(err, pgx.ErrNoRows) {
			http.Error(w, "Domain not found", http.StatusNotFound)
			return
		}
		if err != nil {
			slog.Error("domain lookup failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		rows, err := dbPool.Query(ctx, `SELECT s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name, s.first_seen, s.last_seen, COUNT(DISTINCT dr.host_id) FILTER (WHERE dr.inactive_at IS NULL) AS ip_count FROM subdomains s LEFT JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id WHERE s.base_domain_id = $1 GROUP BY s.subdomain_id, s.base_domain_id, s.subdomain_name, s.full_domain_name, s.first_seen, s.last_seen ORDER BY s.last_seen DESC NULLS LAST, s.subdomain_id DESC LIMIT $2 OFFSET $3`, baseDomain.BaseDomainID, limit+1, offset)
		if err != nil {
			slog.Error("domain subdomain query failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		subdomains := make([]models.Subdomain, 0, limit)
		for rows.Next() {
			var subdomain models.Subdomain
			if err := rows.Scan(&subdomain.SubdomainID, &subdomain.BaseDomainID, &subdomain.SubdomainName, &subdomain.FullDomainName, &subdomain.FirstSeen, &subdomain.LastSeen, &subdomain.IPCount); err != nil {
				slog.Error("domain subdomain row scan failed")
				http.Error(w, "Internal server error", http.StatusInternalServerError)
				return
			}
			subdomains = append(subdomains, subdomain)
		}
		if err := rows.Err(); err != nil {
			slog.Error("domain subdomain rows failed")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		hasMore := len(subdomains) > limit
		if hasMore {
			subdomains = subdomains[:limit]
		}
		writeJSON(w, models.BaseDomainWithSubdomains{BaseDomain: baseDomain, Subdomains: subdomains, Limit: limit, Offset: offset, HasMore: hasMore})
	}
}
