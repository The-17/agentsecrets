package proxy

import (
	"strings"
	"testing"
	"time"
)

// TestLegacyAuditPayloadDropsFullURL guards the audit export boundary: the
// control plane receives the target domain and path, never a full URL whose
// query string may hold caller data.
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
	if strings.Contains(path, "?") || strings.Contains(path, "token") {
		t.Fatalf("target_path leaked query material: %q", path)
	}
}
