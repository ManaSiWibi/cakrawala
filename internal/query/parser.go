package query

import (
	"fmt"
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
			// Country codes should be uppercase
			value = strings.ToUpper(value)
			if len(value) == 2 {
				q.Country = value
			}
		default:
			// Unknown field, skip
			continue
		}

		q.Conditions = append(q.Conditions, cond)
	}

	return q, nil
}

// tokenize splits a query string into tokens, preserving quoted strings
func tokenize(query string) []string {
	var tokens []string
	var current strings.Builder
	inQuotes := false
	quoteChar := byte(0)

	for i := 0; i < len(query); i++ {
		char := query[i]

		if char == '"' || char == '\'' {
			if !inQuotes {
				inQuotes = true
				quoteChar = char
				if current.Len() > 0 {
					tokens = append(tokens, current.String())
					current.Reset()
				}
			} else if char == quoteChar {
				inQuotes = false
				quoteChar = 0
				if current.Len() > 0 {
					tokens = append(tokens, current.String())
					current.Reset()
				}
			} else {
				current.WriteByte(char)
			}
		} else if char == ' ' || char == '\t' {
			if !inQuotes {
				if current.Len() > 0 {
					tokens = append(tokens, current.String())
					current.Reset()
				}
			} else {
				current.WriteByte(char)
			}
		} else {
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
