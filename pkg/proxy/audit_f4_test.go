package proxy

import (
	"strings"
	"testing"
	"time"
)

// TestLegacyAuditPayloadDropsFullURL is the F4 regression. The exported audit
// record must carry only the domain and path, never the full URL (which can
// contain a query string), and must not carry an allowlist copy.
func TestLegacyAuditPayloadDropsFullURL(t *testing.T) {
	e := AuditEvent{
		ID:          "evt-1",
		Timestamp:   time.Now(),
		Environment: "production",
		Domain:      "api.example.com",
		TargetURL:   "https://api.example.com/v1/charge?token=abc&customer=123",
		Method:      "POST",
	}

	payload := legacyAuditPayload(e)

	if _, ok := payload["target_url"]; ok {
		t.Fatal("payload still carries the full target URL")
	}
	if _, ok := payload["allowlist_snapshot"]; ok {
		t.Fatal("payload still carries an allowlist snapshot")
	}
	if got := payload["target_domain"]; got != "api.example.com" {
		t.Fatalf("target_domain = %v, want api.example.com", got)
	}
	path, _ := payload["target_path"].(string)
	if path != "/v1/charge" {
		t.Fatalf("target_path = %q, want /v1/charge", path)
	}
	if strings.Contains(path, "token") || strings.Contains(path, "?") {
		t.Fatalf("target_path leaked query material: %q", path)
	}
}
