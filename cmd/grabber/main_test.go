package main

import (
	"testing"
)

func TestGetDefaultPort(t *testing.T) {
	tests := map[string]int{
		"http":     80,
		"HTTPS":    443,
		"tls":      443,
		"ssh":      22,
		"ftp":      21,
		"mysql":    3306,
		"postgres": 5432,
		"mongodb":  27017,
		"redis":    6379,
		"smb":      445,
		"unknown":  0,
		"":         0,
	}
	for protocol, want := range tests {
		if got := getDefaultPort(protocol); got != want {
			t.Errorf("getDefaultPort(%q) = %d, want %d", protocol, got, want)
		}
	}
}

func TestGetProtocolsToScanAll(t *testing.T) {
	got := getProtocolsToScan("all", 0)
	if len(got) != 18 {
		t.Fatalf("expected 18 protocols for 'all', got %d: %+v", len(got), got)
	}
	for _, p := range got {
		if p.Port == 0 {
			t.Errorf("protocol %q has port 0", p.Name)
		}
	}
}

func TestGetProtocolsToScanCommaSeparated(t *testing.T) {
	got := getProtocolsToScan("http,https", 0)
	if len(got) != 2 {
		t.Fatalf("expected 2 protocols, got %d: %+v", len(got), got)
	}
	if got[0].Name != "http" || got[0].Port != 80 {
		t.Errorf("got[0] = %+v", got[0])
	}
	if got[1].Name != "https" || got[1].Port != 443 {
		t.Errorf("got[1] = %+v", got[1])
	}
}

func TestGetProtocolsToScanCommaSeparatedDedups(t *testing.T) {
	got := getProtocolsToScan("http,http,https", 0)
	if len(got) != 2 {
		t.Fatalf("expected 2 protocols after dedup, got %d: %+v", len(got), got)
	}
}

func TestGetProtocolsToScanSingleDefaultPort(t *testing.T) {
	got := getProtocolsToScan("ssh", 0)
	if len(got) != 1 || got[0].Port != 22 {
		t.Fatalf("got %+v", got)
	}
}

func TestGetProtocolsToScanSingleExplicitPort(t *testing.T) {
	got := getProtocolsToScan("ssh", 2222)
	if len(got) != 1 || got[0].Port != 2222 {
		t.Fatalf("got %+v", got)
	}
}

func TestGetProtocolsToScanInvalidProtocol(t *testing.T) {
	got := getProtocolsToScan("nonsense", 0)
	if got != nil {
		t.Fatalf("expected nil for unsupported protocol, got %+v", got)
	}
}

func TestIsDomainName(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"sub.example.com", true},
		{"192.168.1.1", false},
		{"::1", false},
		{"localhost", false},
	}
	for _, tt := range tests {
		if got := isDomainName(tt.host); got != tt.want {
			t.Errorf("isDomainName(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}

func TestServiceKeySupportsIPv6(t *testing.T) {
	if got := serviceKey("2001:db8::1", 443); got != "[2001:db8::1]:443" {
		t.Fatalf("serviceKey() = %q", got)
	}
}

func TestExtractSoftwareFromBannerKnownPattern(t *testing.T) {
	tests := map[string]string{
		"SSH-2.0-OpenSSH_8.9":                 "OpenSSH",
		"220 ProFTPD 1.3.5 Server":            "ProFTPD",
		"nginx/1.18.0":                        "nginx",
		"Microsoft-IIS/10.0":                  "IIS",
		"220 mail.example.com ESMTP Sendmail": "Sendmail",
	}
	for banner, want := range tests {
		if got := extractSoftwareFromBanner(banner); got != want {
			t.Errorf("extractSoftwareFromBanner(%q) = %q, want %q", banner, got, want)
		}
	}
}

func TestExtractSoftwareFromBannerFallsBackToFirstWord(t *testing.T) {
	got := extractSoftwareFromBanner("CustomServer/2.0 ready")
	if got != "CustomServer/2.0" {
		t.Errorf("got %q, want %q", got, "CustomServer/2.0")
	}
}

func TestExtractSoftwareFromBannerEmpty(t *testing.T) {
	if got := extractSoftwareFromBanner(""); got != "" {
		t.Errorf("got %q, want empty", got)
	}
	if got := extractSoftwareFromBanner("   "); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

func TestExtractHTMLTitle(t *testing.T) {
	body := "<html><head><title> My Page </title></head><body></body></html>"
	if got := extractHTMLTitle(body); got != "My Page" {
		t.Errorf("got %q, want %q", got, "My Page")
	}
}

func TestExtractHTMLTitleCaseInsensitive(t *testing.T) {
	body := "<HTML><HEAD><TITLE>Upper</TITLE></HEAD></HTML>"
	if got := extractHTMLTitle(body); got != "Upper" {
		t.Errorf("got %q, want %q", got, "Upper")
	}
}

func TestExtractHTMLTitleMissing(t *testing.T) {
	if got := extractHTMLTitle("<html><body>no title here</body></html>"); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

func TestExtractTLSInfoBasic(t *testing.T) {
	tls := map[string]interface{}{
		"version": "TLS 1.3",
		"handshake_log": map[string]interface{}{
			"cipher_suite": "TLS_AES_128_GCM_SHA256",
			"server_certificates": map[string]interface{}{
				"certificate": map[string]interface{}{
					"raw": "base64rawcert==",
					"parsed": map[string]interface{}{
						"subject": map[string]interface{}{
							"common_name": "example.com",
						},
						"issuer": map[string]interface{}{
							"common_name": "Example CA",
						},
						"validity": map[string]interface{}{
							"not_before": "2024-01-01T00:00:00Z",
							"not_after":  "2025-01-01T00:00:00Z",
						},
					},
				},
			},
		},
	}

	info := extractTLSInfo(tls)
	if info["version"] != "TLS 1.3" {
		t.Errorf("version = %v", info["version"])
	}
	if info["cipher"] != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("cipher = %v", info["cipher"])
	}
	if info["certificate_raw"] != "base64rawcert==" {
		t.Errorf("certificate_raw = %v", info["certificate_raw"])
	}
	if info["certificate_cn"] != "example.com" {
		t.Errorf("certificate_cn = %v", info["certificate_cn"])
	}
	if info["certificate_issuer"] != "Example CA" {
		t.Errorf("certificate_issuer = %v", info["certificate_issuer"])
	}
	if info["certificate_valid_from"] != "2024-01-01T00:00:00Z" {
		t.Errorf("certificate_valid_from = %v", info["certificate_valid_from"])
	}
	if info["certificate_valid_to"] != "2025-01-01T00:00:00Z" {
		t.Errorf("certificate_valid_to = %v", info["certificate_valid_to"])
	}
}

func TestExtractTLSInfoEmpty(t *testing.T) {
	info := extractTLSInfo(map[string]interface{}{})
	if len(info) != 0 {
		t.Errorf("expected empty info, got %+v", info)
	}
}

func TestExtractBannerDataSSH(t *testing.T) {
	result := &ZGrabResult{
		IP:   "1.2.3.4",
		Port: 22,
		Data: map[string]interface{}{
			"ssh": map[string]interface{}{
				"banner": "SSH-2.0-OpenSSH_8.9",
			},
		},
	}
	data := extractBannerData(result, "ssh")
	if data.Software != "OpenSSH_8.9" {
		t.Errorf("Software = %q, want %q", data.Software, "OpenSSH_8.9")
	}
	if data.Banner == "" {
		t.Error("expected non-empty banner (raw result should always be stored)")
	}
}

func TestExtractBannerDataHTTPStatusAndServer(t *testing.T) {
	result := &ZGrabResult{
		IP:   "1.2.3.4",
		Port: 80,
		Data: map[string]interface{}{
			"http": map[string]interface{}{
				"response": map[string]interface{}{
					"status_code": float64(200),
					"headers": map[string]interface{}{
						"Server": "nginx/1.18.0",
					},
					"body": "<html><head><title>Home</title></head></html>",
				},
			},
		},
	}
	data := extractBannerData(result, "http")
	if data.HTTPStatusCode == nil || *data.HTTPStatusCode != 200 {
		t.Errorf("HTTPStatusCode = %v, want 200", data.HTTPStatusCode)
	}
	if data.Software != "nginx" || data.Version != "1.18.0" {
		t.Errorf("Software/Version = %q/%q, want nginx/1.18.0", data.Software, data.Version)
	}
	if data.HTTPBodyRaw == "" {
		t.Error("expected non-empty HTTPBodyRaw")
	}
	if title, ok := data.Metadata["title"]; !ok || title != "Home" {
		t.Errorf("Metadata[title] = %v, want Home", title)
	}
}

func TestExtractBannerDataEmptyData(t *testing.T) {
	result := &ZGrabResult{IP: "1.2.3.4", Port: 22, Data: map[string]interface{}{}}
	data := extractBannerData(result, "ssh")
	if data.Banner != "" || data.Software != "" {
		t.Errorf("expected empty banner data, got %+v", data)
	}
}
