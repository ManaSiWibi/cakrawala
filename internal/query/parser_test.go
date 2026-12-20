package query

import (
	"reflect"
	"testing"
)

func TestParseEmpty(t *testing.T) {
	q, err := Parse("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if q.HasConditions() {
		t.Fatalf("expected no conditions, got %+v", q.Conditions)
	}
}

func TestParseFreeText(t *testing.T) {
	q, err := Parse("nginx")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(q.Conditions) != 1 {
		t.Fatalf("expected 1 condition, got %d", len(q.Conditions))
	}
	cond := q.Conditions[0]
	if cond.Field != "software" || cond.Op != "like" || cond.Value != "nginx" {
		t.Fatalf("unexpected condition: %+v", cond)
	}
}

func TestParseFields(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantField string
		wantOp    string
		wantValue string
		wantNum   int64
	}{
		{"software", "software:nginx", "software", "like", "nginx", 0},
		{"version", "version:1.18", "version", "like", "1.18", 0},
		{"city", "city:Jakarta", "city", "like", "Jakarta", 0},
		{"ccTLD", "cctld:ID", "cctld", "eq", "id", 0},
		{"ccTLD leading dot", "cctld:.uk", "cctld", "eq", "uk", 0},
		{"port", "port:443", "port", "eq", "443", 443},
		{"asn", "asn:15169", "asn", "eq", "15169", 15169},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, err := Parse(tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(q.Conditions) != 1 {
				t.Fatalf("expected 1 condition, got %d: %+v", len(q.Conditions), q.Conditions)
			}
			cond := q.Conditions[0]
			if cond.Field != tt.wantField {
				t.Errorf("Field = %q, want %q", cond.Field, tt.wantField)
			}
			if cond.Op != tt.wantOp {
				t.Errorf("Op = %q, want %q", cond.Op, tt.wantOp)
			}
			if cond.Value != tt.wantValue {
				t.Errorf("Value = %q, want %q", cond.Value, tt.wantValue)
			}
			if cond.Number != tt.wantNum {
				t.Errorf("Number = %d, want %d", cond.Number, tt.wantNum)
			}
		})
	}
}

func TestParseCountryUppercased(t *testing.T) {
	q, err := Parse("country:us")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if q.Country != "US" {
		t.Fatalf("Country = %q, want %q", q.Country, "US")
	}
	// cond.Value must also be uppercased - it's what actually gets bound into the
	// SQL parameter, and country_code is stored/compared uppercase.
	if len(q.Conditions) != 1 || q.Conditions[0].Value != "US" {
		t.Fatalf("unexpected conditions: %+v", q.Conditions)
	}
}

func TestParseInvalidNumeric(t *testing.T) {
	if _, err := Parse("port:notanumber"); err == nil {
		t.Fatal("expected invalid port error")
	}
	if _, err := Parse("asn:notanumber"); err == nil {
		t.Fatal("expected invalid ASN error")
	}
}

func TestParseUnknownFieldRejected(t *testing.T) {
	if _, err := Parse("bogusfield:value"); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestParseQuotedValueWithSpaces(t *testing.T) {
	q, err := Parse(`city:"New York"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if q.City != "New York" {
		t.Fatalf("City = %q, want %q", q.City, "New York")
	}
}

func TestParseMultipleConditions(t *testing.T) {
	q, err := Parse("software:nginx port:443 country:US")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(q.Conditions) != 3 {
		t.Fatalf("expected 3 conditions, got %d: %+v", len(q.Conditions), q.Conditions)
	}
	if q.Software != "nginx" || q.Port != 443 || q.Country != "US" {
		t.Fatalf("unexpected query struct: %+v", q)
	}
}

func TestTokenizeQuotedAndPlain(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"a b c", []string{"a", "b", "c"}},
		{`city:"New York" port:443`, []string{"city:New York", "port:443"}},
		{`city:"O'Brien"`, []string{"city:O'Brien"}},
		{"  spaced   out  ", []string{"spaced", "out"}},
		{"", nil},
	}

	for _, tt := range tests {
		got, err := tokenize(tt.input)
		if err != nil {
			t.Fatalf("tokenize(%q): %v", tt.input, err)
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("tokenize(%q) = %#v, want %#v", tt.input, got, tt.want)
		}
	}
}

func TestParseRejectsUnterminatedQuote(t *testing.T) {
	if _, err := Parse(`city:"New York`); err == nil {
		t.Fatal("expected unterminated quote error")
	}
}

func TestBuildSQLNoConditions(t *testing.T) {
	q := &Query{}
	where, params := q.BuildSQL()
	if where != "" {
		t.Errorf("where = %q, want empty", where)
	}
	if len(params) != 0 {
		t.Errorf("params = %+v, want empty", params)
	}
}

func TestBuildSQLSingleCondition(t *testing.T) {
	q, err := Parse("software:nginx")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	where, params := q.BuildSQL()
	if where != "s.software ILIKE $1" {
		t.Errorf("where = %q", where)
	}
	if len(params) != 1 || params[0] != "%nginx%" {
		t.Errorf("params = %+v", params)
	}
}

func TestBuildSQLMultipleConditionsOrderAndPlaceholders(t *testing.T) {
	q, err := Parse("software:nginx port:443 country:US")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	where, params := q.BuildSQL()
	wantWhere := "s.software ILIKE $1 AND s.port = $2 AND h.country_code = $3"
	if where != wantWhere {
		t.Errorf("where = %q, want %q", where, wantWhere)
	}
	wantParams := []interface{}{"%nginx%", int64(443), "US"}
	if !reflect.DeepEqual(params, wantParams) {
		t.Errorf("params = %#v, want %#v", params, wantParams)
	}
}

func TestBuildSQLCityAndVersionUseILIKE(t *testing.T) {
	q, err := Parse(`city:"New York" version:1.18`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	where, params := q.BuildSQL()
	wantWhere := "h.city ILIKE $1 AND s.version ILIKE $2"
	if where != wantWhere {
		t.Errorf("where = %q, want %q", where, wantWhere)
	}
	wantParams := []interface{}{"%New York%", "%1.18%"}
	if !reflect.DeepEqual(params, wantParams) {
		t.Errorf("params = %#v, want %#v", params, wantParams)
	}
}

func TestBuildSQLCCTLD(t *testing.T) {
	q, err := Parse("cctld:id")
	if err != nil {
		t.Fatal(err)
	}
	where, params := q.BuildSQL()
	wantWhere := "EXISTS (SELECT 1 FROM dns_records dr JOIN subdomains sd ON sd.subdomain_id = dr.subdomain_id JOIN base_domains bd ON bd.base_domain_id = sd.base_domain_id WHERE dr.host_id = h.host_id AND dr.inactive_at IS NULL AND (bd.tld = $1 OR bd.tld LIKE '%.%' || $1))"
	if where != wantWhere {
		t.Fatalf("where = %q, want %q", where, wantWhere)
	}
	if !reflect.DeepEqual(params, []interface{}{"id"}) {
		t.Fatalf("params = %#v, want []interface{}{[31m\"id\"[0m}", params)
	}
}

func TestParseInvalidCCTLD(t *testing.T) {
	for _, input := range []string{"cctld:com", "cctld:x", "cctld:1d", "cctld:*.id"} {
		if _, err := Parse(input); err == nil {
			t.Errorf("Parse(%q) expected an error", input)
		}
	}
}

func TestBuildSQLASN(t *testing.T) {
	q, err := Parse("asn:15169")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	where, params := q.BuildSQL()
	if where != "h.asn = $1" {
		t.Errorf("where = %q", where)
	}
	if len(params) != 1 || params[0] != int64(15169) {
		t.Errorf("params = %+v", params)
	}
}
