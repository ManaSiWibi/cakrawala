package query

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Query represents a parsed search query.
type Query struct {
	Software   string
	Port       int
	Country    string
	ASN        int64
	City       string
	Version    string
	CIDR       string
	CCTLD      string
	Conditions []Condition
}

// Condition represents a single query condition.
type Condition struct {
	Field  string
	Value  string
	Op     string // "eq", "like", "gt", "lt"
	Number int64  // For numeric fields
}

// Parse parses a query string into a Query struct. Every predicate must be
// understood and valid; silently dropping a predicate would broaden a query.
func Parse(queryStr string) (*Query, error) {
	q := &Query{Conditions: []Condition{}}
	if strings.TrimSpace(queryStr) == "" {
		return q, nil
	}

	tokens, err := tokenize(queryStr)
	if err != nil {
		return nil, err
	}
	for _, token := range tokens {
		if token == "" {
			continue
		}
		if !strings.Contains(token, ":") {
			q.Conditions = append(q.Conditions, Condition{Field: "software", Value: token, Op: "like"})
			continue
		}

		parts := strings.SplitN(token, ":", 2)
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		value := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		if key == "" || value == "" {
			return nil, fmt.Errorf("invalid predicate %q", token)
		}
		cond := Condition{Field: key, Value: value, Op: "eq"}

		switch key {
		case "software", "version", "city":
			cond.Op = "like"
			switch key {
			case "software":
				q.Software = value
			case "version":
				q.Version = value
			case "city":
				q.City = value
			}
		case "port":
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid port %q", value)
			}
			cond.Number = int64(port)
			q.Port = port
		case "asn":
			asn, err := strconv.ParseInt(value, 10, 64)
			if err != nil || asn < 0 {
				return nil, fmt.Errorf("invalid ASN %q", value)
			}
			cond.Number = asn
			q.ASN = asn
		case "country":
			value = strings.ToUpper(value)
			if len(value) != 2 {
				return nil, fmt.Errorf("country must be a two-letter code")
			}
			cond.Value = value
			q.Country = value
		case "cctld":
			value = strings.TrimPrefix(strings.ToLower(value), ".")
			if len(value) != 2 || value[0] < 'a' || value[0] > 'z' || value[1] < 'a' || value[1] > 'z' {
				return nil, fmt.Errorf("ccTLD must be a two-letter country-code suffix")
			}
			cond.Value = value
			q.CCTLD = value
		case "cidr":
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				addr, addrErr := netip.ParseAddr(value)
				if addrErr != nil {
					return nil, fmt.Errorf("invalid CIDR/IP %q", value)
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			cond.Value = prefix.String()
			q.CIDR = prefix.String()
		default:
			return nil, fmt.Errorf("unknown query field %q", key)
		}
		q.Conditions = append(q.Conditions, cond)
	}
	return q, nil
}

// tokenize splits a query string on unquoted whitespace, preserving quoted
// strings (including field:"quoted value") as one token.
func tokenize(query string) ([]string, error) {
	var tokens []string
	var current strings.Builder
	inQuotes := false
	var quoteChar byte
	for i := 0; i < len(query); i++ {
		char := query[i]
		switch {
		case (char == '"' || char == '\'') && !inQuotes:
			inQuotes = true
			quoteChar = char
		case inQuotes && char == quoteChar:
			inQuotes = false
			quoteChar = 0
		case inQuotes:
			current.WriteByte(char)
		case char == ' ' || char == '\t' || char == '\n' || char == '\r':
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(char)
		}
	}
	if inQuotes {
		return nil, fmt.Errorf("unterminated quoted value")
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}
	return tokens, nil
}

// BuildSQL builds a parameterized SQL WHERE clause and parameters.
func (q *Query) BuildSQL() (string, []interface{}) {
	if len(q.Conditions) == 0 {
		return "", []interface{}{}
	}
	conditions := make([]string, 0, len(q.Conditions))
	params := make([]interface{}, 0, len(q.Conditions))
	for i, cond := range q.Conditions {
		param := i + 1
		switch cond.Field {
		case "software":
			conditions = append(conditions, fmt.Sprintf("s.software ILIKE $%d", param))
			params = append(params, "%"+cond.Value+"%")
		case "version":
			conditions = append(conditions, fmt.Sprintf("s.version ILIKE $%d", param))
			params = append(params, "%"+cond.Value+"%")
		case "port":
			conditions = append(conditions, fmt.Sprintf("s.port = $%d", param))
			params = append(params, cond.Number)
		case "country":
			conditions = append(conditions, fmt.Sprintf("h.country_code = $%d", param))
			params = append(params, cond.Value)
		case "asn":
			conditions = append(conditions, fmt.Sprintf("h.asn = $%d", param))
			params = append(params, cond.Number)
		case "city":
			conditions = append(conditions, fmt.Sprintf("h.city ILIKE $%d", param))
			params = append(params, "%"+cond.Value+"%")
		case "cidr":
			conditions = append(conditions, fmt.Sprintf("h.ip_address <<= $%d::cidr", param))
			params = append(params, cond.Value)
		case "cctld":
			conditions = append(conditions, fmt.Sprintf("EXISTS (SELECT 1 FROM dns_records dr JOIN subdomains sd ON sd.subdomain_id = dr.subdomain_id JOIN base_domains bd ON bd.base_domain_id = sd.base_domain_id WHERE dr.host_id = h.host_id AND dr.inactive_at IS NULL AND (bd.tld = $%d OR bd.tld LIKE '%%.%%' || $%d))", param, param))
			params = append(params, cond.Value)
		default:
			// Parse prevents this path for user input. Keep BuildSQL safe for a
			// manually constructed Query as well by refusing unknown predicates.
			return "", nil
		}
	}
	return strings.Join(conditions, " AND "), params
}

// Validate validates manually constructed queries before they reach SQL.
func (q *Query) Validate() error {
	for _, condition := range q.Conditions {
		switch condition.Field {
		case "software", "version", "city", "country", "cidr", "port", "asn", "cctld":
		default:
			return fmt.Errorf("unknown query field %q", condition.Field)
		}
	}
	return nil
}

// HasConditions returns true if the query has any conditions.
func (q *Query) HasConditions() bool { return len(q.Conditions) > 0 }
