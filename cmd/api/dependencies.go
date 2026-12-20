package main

import (
	"context"
	"sort"
	"strings"

	"github.com/cakrawala/internal/db"
)

// Country dependency graph: for every country with a government ccTLD (gov.xx, go.xx, mil.xx...),
// which networks (ASNs) host its domains, nameservers and mail, and in which countries those servers sit.

// countryDependencyEdgesPerRole caps ASN/location edges kept for each country and role. Domains outside the
// kept edges still count in the role totals, so the role summary stays exact while the graph shows the top links.
const countryDependencyEdgesPerRole = 30

// countryDependencyRoles fixes the order roles are returned in.
var countryDependencyRoles = []string{"hosting", "dns", "mail"}

type countryDependencyRole struct {
	Role    string `json:"role"`
	Domains int64  `json:"domains"`
	// Domestic: every located server is in the country. Mixed: servers both inside and outside it.
	// Foreign: every located server is outside it. Domains whose servers have no known location are in none of the three.
	Domestic int64 `json:"domestic"`
	Mixed    int64 `json:"mixed"`
	Foreign  int64 `json:"foreign"`
}

type countryDependencyEdge struct {
	Role         string `json:"role"`
	ASN          int64  `json:"asn"`
	Organization string `json:"organization"`
	ASDomain     string `json:"as_domain"`
	Location     string `json:"location"`
	Domains      int64  `json:"domains"`
}

type countryDependency struct {
	Country string                  `json:"country"`
	TLDs    []string                `json:"tlds"`
	Domains int64                   `json:"domains"`
	Roles   []countryDependencyRole `json:"roles"`
	Edges   []countryDependencyEdge `json:"edges"`
}

type countryDependenciesResponse struct {
	WindowDays int                 `json:"window_days"`
	Countries  []countryDependency `json:"countries"`
}

// countryDependencyRow is one row of the combined query; Kind says which of the other fields are meaningful.
type countryDependencyRow struct {
	Kind, Country, Role string
	ASN                 int64
	Label, ASDomain     string
	Location            string
	N, A, B, C          int64
}

func buildCountryDependencies(rows []countryDependencyRow) countryDependenciesResponse {
	byCountry := make(map[string]*countryDependency)
	get := func(code string) *countryDependency {
		c := byCountry[code]
		if c == nil {
			c = &countryDependency{Country: code, TLDs: []string{}, Roles: []countryDependencyRole{}, Edges: []countryDependencyEdge{}}
			byCountry[code] = c
		}
		return c
	}
	for _, r := range rows {
		switch r.Kind {
		case "country":
			c := get(r.Country)
			c.Domains = r.N
			c.TLDs = strings.Split(r.Label, ",")
		case "role":
			c := get(r.Country)
			c.Roles = append(c.Roles, countryDependencyRole{Role: r.Role, Domains: r.N, Domestic: r.A, Mixed: r.B, Foreign: r.C})
		case "edge":
			c := get(r.Country)
			c.Edges = append(c.Edges, countryDependencyEdge{Role: r.Role, ASN: r.ASN, Organization: r.Label, ASDomain: r.ASDomain, Location: r.Location, Domains: r.N})
		}
	}
	response := countryDependenciesResponse{WindowDays: resolverCoverageWindowDays, Countries: make([]countryDependency, 0, len(byCountry))}
	for _, c := range byCountry {
		sort.SliceStable(c.Roles, func(i, j int) bool { return roleOrder(c.Roles[i].Role) < roleOrder(c.Roles[j].Role) })
		sort.SliceStable(c.Edges, func(i, j int) bool {
			if a, b := roleOrder(c.Edges[i].Role), roleOrder(c.Edges[j].Role); a != b {
				return a < b
			}
			return c.Edges[i].Domains > c.Edges[j].Domains
		})
		response.Countries = append(response.Countries, *c)
	}
	sort.Slice(response.Countries, func(i, j int) bool {
		if response.Countries[i].Domains != response.Countries[j].Domains {
			return response.Countries[i].Domains > response.Countries[j].Domains
		}
		return response.Countries[i].Country < response.Countries[j].Country
	})
	return response
}

func roleOrder(role string) int {
	for i, r := range countryDependencyRoles {
		if r == role {
			return i
		}
	}
	return len(countryDependencyRoles)
}

func handleCountryDependencies(dbPool *db.Pool) *cachedEndpoint {
	return cachedJSON("country dependencies", resolverCacheTTL, func(ctx context.Context) (any, error) {
		// rec is deduplicated before aggregating: counting DISTINCT over the raw join is about twice as slow.
		const dependenciesSQL = `WITH gov AS (
				SELECT s.subdomain_id, UPPER(RIGHT(b.tld, 2)) AS country, b.tld
				FROM subdomains s JOIN base_domains b ON b.base_domain_id = s.base_domain_id
				WHERE s.last_resolution_at >= NOW() - INTERVAL '30 days'
					AND b.tld ~ '^(gov|go|gouv|gob|govt|mil)\.[a-z]{2}$'
			), rec AS MATERIALIZED (
				SELECT DISTINCT g.country, g.subdomain_id,
					CASE d.record_type WHEN 'NS' THEN 'dns' WHEN 'MX' THEN 'mail' ELSE 'hosting' END AS role,
					COALESCE(h.asn, 0) AS asn, UPPER(NULLIF(BTRIM(h.country_code), '')) AS loc
				FROM gov g
				JOIN dns_records d ON d.subdomain_id = g.subdomain_id AND d.inactive_at IS NULL
					AND d.record_type IN ('A', 'AAAA', 'NS', 'MX')
				JOIN hosts h ON h.host_id = d.host_id
			), edge AS (
				SELECT country, role, asn, loc, COUNT(*) AS n,
					ROW_NUMBER() OVER (PARTITION BY country, role ORDER BY COUNT(*) DESC, asn, loc) AS rn
				FROM rec GROUP BY country, role, asn, loc
			), flags AS (
				SELECT country, role, subdomain_id,
					COALESCE(BOOL_OR(loc = country), FALSE) AS dom, COALESCE(BOOL_OR(loc <> country), FALSE) AS frn
				FROM rec GROUP BY country, role, subdomain_id
			)
			SELECT 'country' AS kind, country, '' AS role, 0::bigint AS asn, STRING_AGG(DISTINCT tld, ',' ORDER BY tld) AS label,
				'' AS as_domain, '' AS loc, COUNT(*) AS n, 0::bigint AS a, 0::bigint AS b, 0::bigint AS c
			FROM gov GROUP BY country
			UNION ALL
			SELECT 'role', country, role, 0, '', '', '', COUNT(*),
				COUNT(*) FILTER (WHERE dom AND NOT frn), COUNT(*) FILTER (WHERE dom AND frn), COUNT(*) FILTER (WHERE frn AND NOT dom)
			FROM flags GROUP BY country, role
			UNION ALL
			SELECT 'edge', e.country, e.role, e.asn, COALESCE(a.organization, ''), COALESCE(a.as_domain, ''), COALESCE(e.loc, ''), e.n, 0, 0, 0
			FROM edge e LEFT JOIN asns a ON a.asn = e.asn
			WHERE e.rn <= $1`
		rows, err := dbPool.Query(ctx, dependenciesSQL, countryDependencyEdgesPerRole)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		var raw []countryDependencyRow
		for rows.Next() {
			var r countryDependencyRow
			if err := rows.Scan(&r.Kind, &r.Country, &r.Role, &r.ASN, &r.Label, &r.ASDomain, &r.Location, &r.N, &r.A, &r.B, &r.C); err != nil {
				return nil, err
			}
			raw = append(raw, r)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return buildCountryDependencies(raw), nil
	})
}
