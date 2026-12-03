package proxy

import (
	"testing"
	"time"
)

// TestLegacyAuditPayloadKeepsLocalBinding pins finding 14: the cloud copy of
// an `env` audit row must carry the child-process binding recorded locally.
func TestLegacyAuditPayloadKeepsLocalBinding(t *testing.T) {
	e := AuditEvent{
		ID:              "evt-env-1",
		Timestamp:       time.Now(),
		Domain:          "env",
		ChildBinary:     "/usr/bin/node",
		ChildHash:       "sha256:abcdef",
		ChildPID:        1234,
		CredentialHosts: []string{"api.stripe.com", "api.openai.com"},
	}

	payload := legacyAuditPayload(e)
	for key, want := range map[string]interface{}{
		"child_binary":    "/usr/bin/node",
		"child_hash":      "sha256:abcdef",
		"child_pid":       1234,
		"credential_hosts": "api.stripe.com,api.openai.com",
	} {
		if got := payload[key]; got != want {
			t.Errorf("payload[%q] = %v, want %v", key, got, want)
		}
	}

	// Proxy rows have no child; do not invent one in the cloud payload.
	proxyPayload := legacyAuditPayload(AuditEvent{ID: "evt-proxy-1", Timestamp: time.Now()})
	for _, key := range []string{"child_binary", "child_hash", "child_pid", "credential_hosts"} {
		if _, ok := proxyPayload[key]; ok {
			t.Errorf("proxy payload unexpectedly has %q", key)
		}
	}
}
