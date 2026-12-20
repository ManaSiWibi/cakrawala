package adminjobs

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

// Plan is a validated job request: canonical parameters for storage/display
// and the user-derived command-line flags. Every flag is a single
// "-name=value" token so a value can never be parsed as another flag.
type Plan struct {
	Type   string
	Params json.RawMessage
	Flags  []string
}

// grabberProtocols is the explicit grabber allowlist. "all" is deliberately
// absent.
var grabberProtocols = map[string]struct{}{
	"http": {}, "tls": {}, "ssh": {}, "smtp": {}, "ftp": {}, "imap": {}, "pop3": {},
	"mongodb": {}, "mysql": {}, "postgres": {}, "redis": {}, "telnet": {},
	"bacnet": {}, "fox": {}, "modbus": {}, "ntp": {}, "oracle": {}, "smb": {},
}

const (
	maxGrabberProtocols = 3
	maxPorts            = 32
	maxTLDLength        = 253
	maxLabelLength      = 63
)

type resolverParams struct {
	Workers        *int `json:"workers"`
	SkipRecentDays *int `json:"skip_recent_days"`
	OnlyNew        bool `json:"only_new"`
}

type scannerParams struct {
	Days      *int   `json:"days"`
	Workers   *int   `json:"workers"`
	Ports     string `json:"ports"`
	Transport string `json:"transport"`
	TLD       string `json:"tld,omitempty"`
}

type grabberParams struct {
	Protocols []string `json:"protocols"`
	Days      *int     `json:"days"`
	Workers   *int     `json:"workers"`
	Rescan    bool     `json:"rescan"`
	TLD       string   `json:"tld,omitempty"`
}

func invalid(msg string) error { return &ValidationError{Msg: msg} }

// ParseRequest validates a job type and its raw JSON parameters.
func ParseRequest(jobType string, raw json.RawMessage) (Plan, error) {
	switch jobType {
	case TypeResolver:
		return parseResolver(raw)
	case TypeScanner:
		return parseScanner(raw)
	case TypeGrabber:
		return parseGrabber(raw)
	default:
		return Plan{}, invalid("type must be one of resolver, scanner, grabber")
	}
}

// decodeStrict decodes exactly one JSON object, rejecting unknown fields,
// wrong types and trailing data.
func decodeStrict(raw json.RawMessage, v any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return invalid("parameters must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) && typeErr.Field != "" {
			return invalid("parameter " + typeErr.Field + " has the wrong type")
		}
		return invalid("parameters contain unknown fields or invalid values")
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalid("parameters must be a single JSON object")
	}
	return nil
}

func requireRange(name string, v *int, min, max int) (int, error) {
	if v == nil {
		return 0, invalid(name + " is required")
	}
	if *v < min || *v > max {
		return 0, invalid(name + " must be between " + strconv.Itoa(min) + " and " + strconv.Itoa(max))
	}
	return *v, nil
}

func parseResolver(raw json.RawMessage) (Plan, error) {
	var p resolverParams
	if err := decodeStrict(raw, &p); err != nil {
		return Plan{}, err
	}
	workers, err := requireRange("workers", p.Workers, 1, 200)
	if err != nil {
		return Plan{}, err
	}
	skip, err := requireRange("skip_recent_days", p.SkipRecentDays, 0, 30)
	if err != nil {
		return Plan{}, err
	}
	canon, _ := json.Marshal(map[string]any{"workers": workers, "skip_recent_days": skip, "only_new": p.OnlyNew})
	return Plan{
		Type:   TypeResolver,
		Params: canon,
		Flags: []string{
			"-workers=" + strconv.Itoa(workers),
			"-skip-recent-days=" + strconv.Itoa(skip),
			"-only-new=" + strconv.FormatBool(p.OnlyNew),
		},
	}, nil
}

func parseScanner(raw json.RawMessage) (Plan, error) {
	var p scannerParams
	if err := decodeStrict(raw, &p); err != nil {
		return Plan{}, err
	}
	days, err := requireRange("days", p.Days, 1, 7)
	if err != nil {
		return Plan{}, err
	}
	workers, err := requireRange("workers", p.Workers, 1, 100)
	if err != nil {
		return Plan{}, err
	}
	ports, err := normalizePorts(p.Ports)
	if err != nil {
		return Plan{}, err
	}
	transport := p.Transport
	if transport == "" {
		transport = "tcp"
	}
	if transport != "tcp" && transport != "udp" {
		return Plan{}, invalid("transport must be tcp or udp")
	}
	tld, err := normalizeTLD(p.TLD)
	if err != nil {
		return Plan{}, err
	}
	out := scannerParams{Days: &days, Workers: &workers, Ports: ports, Transport: transport, TLD: tld}
	canon, _ := json.Marshal(out)
	flags := []string{
		"-days=" + strconv.Itoa(days),
		"-workers=" + strconv.Itoa(workers),
		"-ports=" + ports,
		"-transport=" + transport,
	}
	if tld != "" {
		flags = append(flags, "-tld="+tld)
	}
	return Plan{Type: TypeScanner, Params: canon, Flags: flags}, nil
}

func parseGrabber(raw json.RawMessage) (Plan, error) {
	var p grabberParams
	if err := decodeStrict(raw, &p); err != nil {
		return Plan{}, err
	}
	if len(p.Protocols) == 0 {
		return Plan{}, invalid("protocols must list at least one protocol")
	}
	seen := make(map[string]struct{}, len(p.Protocols))
	protocols := make([]string, 0, len(p.Protocols))
	for _, proto := range p.Protocols {
		if _, ok := grabberProtocols[proto]; !ok {
			return Plan{}, invalid("protocols contains an unsupported protocol")
		}
		if _, dup := seen[proto]; dup {
			continue
		}
		seen[proto] = struct{}{}
		protocols = append(protocols, proto)
	}
	if len(protocols) > maxGrabberProtocols {
		return Plan{}, invalid("protocols may list at most " + strconv.Itoa(maxGrabberProtocols) + " protocols")
	}
	days, err := requireRange("days", p.Days, 1, 7)
	if err != nil {
		return Plan{}, err
	}
	workers, err := requireRange("workers", p.Workers, 1, 100)
	if err != nil {
		return Plan{}, err
	}
	tld, err := normalizeTLD(p.TLD)
	if err != nil {
		return Plan{}, err
	}
	out := grabberParams{Protocols: protocols, Days: &days, Workers: &workers, Rescan: p.Rescan, TLD: tld}
	canon, _ := json.Marshal(out)
	flags := []string{
		"-protocol=" + strings.Join(protocols, ","),
		"-days=" + strconv.Itoa(days),
		"-workers=" + strconv.Itoa(workers),
		"-rescan=" + strconv.FormatBool(p.Rescan),
	}
	if tld != "" {
		flags = append(flags, "-tld="+tld)
	}
	return Plan{Type: TypeGrabber, Params: canon, Flags: flags}, nil
}

// normalizePorts accepts an explicit comma-separated list of decimal ports
// (1..65535, at most 32 distinct). Ranges, empty entries and the empty string
// (which would mean a full-range scan) are rejected.
func normalizePorts(input string) (string, error) {
	if strings.TrimSpace(input) == "" {
		return "", invalid("ports is required (explicit comma-separated ports; full scans are not allowed)")
	}
	if len(input) > 512 {
		return "", invalid("ports is too long")
	}
	seen := make(map[int]struct{})
	out := make([]string, 0, maxPorts)
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if part == "" || len(part) > 5 {
			return "", invalid("ports must be a comma-separated list of port numbers")
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return "", invalid("ports must be a comma-separated list of port numbers (ranges are not allowed)")
			}
		}
		n, _ := strconv.Atoi(part)
		if n < 1 || n > 65535 {
			return "", invalid("ports must be between 1 and 65535")
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, strconv.Itoa(n))
	}
	if len(out) > maxPorts {
		return "", invalid("ports may list at most " + strconv.Itoa(maxPorts) + " ports")
	}
	return strings.Join(out, ","), nil
}

// normalizeTLD lower-cases and validates an optional TLD filter such as "id" or
// "go.id": dot-separated DNS labels of [a-z0-9-], no leading/trailing hyphen
// (so it can never look like a flag), at most 253 characters.
func normalizeTLD(input string) (string, error) {
	tld := strings.ToLower(strings.TrimSpace(input))
	if tld == "" {
		return "", nil
	}
	if len(tld) > maxTLDLength {
		return "", invalid("tld is too long")
	}
	for _, label := range strings.Split(tld, ".") {
		if label == "" || len(label) > maxLabelLength || label[0] == '-' || label[len(label)-1] == '-' {
			return "", invalid("tld is not a valid domain suffix")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", invalid("tld is not a valid domain suffix")
			}
		}
	}
	return tld, nil
}
