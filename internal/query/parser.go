package query

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Query represents a parsed search query
type Query struct {
	Software   string
	Port       int
	Country    string
	ASN        int64
	City       string
	Version    string
	CIDR       string
	Conditions []Condition
}

// Condition represents a single query condition
type Condition struct {
	Field  string
	Value  string
	Op     string // "eq", "like", "gt", "lt"
	Number int64  // For numeric fields
}

// Parse parses a query string into a Query struct
func Parse(queryStr string) (*Query, error) {
	q := &Query{
		Conditions: []Condition{},
	}

	if queryStr == "" {
		return q, nil
	}

	// Split on whitespace, but preserve quoted strings
	tokens := tokenize(queryStr)

	for _, token := range tokens {
		if token == "" {
			continue
		}

		// Check if it's a key:value pair
		if !strings.Contains(token, ":") {
			// Free text search - treat as software search
			cond := Condition{
				Field: "software",
				Value: token,
				Op:    "like",
			}
			q.Conditions = append(q.Conditions, cond)
			continue
		}

		parts := strings.SplitN(token, ":", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.ToLower(strings.TrimSpace(parts[0]))
		value := strings.TrimSpace(parts[1])

		// Remove quotes if present
		value = strings.Trim(value, `"'`)

		cond := Condition{
			Field: key,
			Value: value,
			Op:    "eq",
		}

		// Determine operation and parse value
		switch key {
		case "software", "version", "city":
			cond.Op = "like"
			// Store in Query struct for convenience
			if key == "software" {
				q.Software = value
			} else if key == "version" {
				q.Version = value
			} else if key == "city" {
				q.City = value
			}
		case "port":
			if port, err := strconv.Atoi(value); err == nil {
				cond.Op = "eq"
				cond.Number = int64(port)
				q.Port = port
			} else {
				// Invalid port, skip
				continue
			}
		case "asn":
			if asn, err := strconv.ParseInt(value, 10, 64); err == nil {
				cond.Op = "eq"
				cond.Number = asn
				q.ASN = asn
			} else {
				// Invalid ASN, skip
				continue
			}
		case "country":
			cond.Op = "eq"
			// Country codes should be uppercase; country_code is stored uppercase and
			// compared with "=", so cond.Value must also be uppercased or lowercase
			// input (e.g. "country:us") would never match any row.
			value = strings.ToUpper(value)
			cond.Value = value
			if len(value) == 2 {
				q.Country = value
			}
		case "cidr":
			// Accept a bare IP (treated as a /32 or /128) or an explicit CIDR range.
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				addr, addrErr := netip.ParseAddr(value)
				if addrErr != nil {
					// Invalid CIDR/IP, skip
					continue
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			cond.Op = "eq"
			cond.Value = prefix.String()
			q.CIDR = prefix.String()
		default:
			// Unknown field, skip
			continue
		}

		q.Conditions = append(q.Conditions, cond)
	}

	return q, nil
}

// tokenize splits a query string into tokens on unquoted whitespace, preserving
// quoted strings (including a leading "field:" prefix immediately followed by a
// quote, e.g. city:"New York") as a single token.
func tokenize(query string) []string {
	var tokens []string
	var current strings.Builder
	inQuotes := false
	quoteChar := byte(0)

	for i := 0; i < len(query); i++ {
		char := query[i]

		switch {
		case (char == '"' || char == '\'') && !inQuotes:
			// Enter quoted mode. The quote character itself is not part of the
			// value, and does not end whatever token is already being built -
			// this is what lets `field:"quoted value"` stay as one token.
			inQuotes = true
			quoteChar = char
		case inQuotes && char == quoteChar:
			// Exit quoted mode. Also not part of the value.
			inQuotes = false
			quoteChar = 0
		case inQuotes:
			// Inside quotes, everything is literal: spaces and any other quote
			// character (e.g. an apostrophe inside a double-quoted value).
			current.WriteByte(char)
		case char == ' ' || char == '\t':
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(char)
		}
	}

	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}

	return tokens
}

// BuildSQL builds a SQL WHERE clause and parameters from the query
func (q *Query) BuildSQL() (string, []interface{}) {
	if len(q.Conditions) == 0 {
		return "", []interface{}{}
	}

	var conditions []string
	var params []interface{}
	paramIndex := 1

	for _, cond := range q.Conditions {
		switch cond.Field {
		case "software":
			conditions = append(conditions, fmt.Sprintf("s.software ILIKE $%d", paramIndex))
			params = append(params, "%"+cond.Value+"%")
			paramIndex++
		case "version":
			conditions = append(conditions, fmt.Sprintf("s.version ILIKE $%d", paramIndex))
			params = append(params, "%"+cond.Value+"%")
			paramIndex++
		case "port":
			conditions = append(conditions, fmt.Sprintf("s.port = $%d", paramIndex))
			params = append(params, cond.Number)
			paramIndex++
		case "country":
			conditions = append(conditions, fmt.Sprintf("h.country_code = $%d", paramIndex))
			params = append(params, cond.Value)
			paramIndex++
		case "asn":
			conditions = append(conditions, fmt.Sprintf("h.asn = $%d", paramIndex))
			params = append(params, cond.Number)
			paramIndex++
		case "city":
			conditions = append(conditions, fmt.Sprintf("h.city ILIKE $%d", paramIndex))
			params = append(params, "%"+cond.Value+"%")
			paramIndex++
		case "cidr":
			conditions = append(conditions, fmt.Sprintf("h.ip_address <<= $%d::cidr", paramIndex))
			params = append(params, cond.Value)
			paramIndex++
		}
	}

	whereClause := strings.Join(conditions, " AND ")
	return whereClause, params
}

// Validate validates the query
func (q *Query) Validate() error {
	// Basic validation - can be extended
	return nil
}

// HasConditions returns true if the query has any conditions
func (q *Query) HasConditions() bool {
	return len(q.Conditions) > 0
}
