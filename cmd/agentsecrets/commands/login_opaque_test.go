package commands

import (
	"errors"
	"strings"
	"testing"
)

// TestOpaqueLoginGuidance covers the real failure seen on the VM: an account
// that enrolled in OPAQUE refuses password sign-in, and the CLI must explain
// that instead of printing a generic [ERR-999].
func TestOpaqueLoginGuidance(t *testing.T) {
	serverErr := errors.New("Login failed: [AUTH-402] API error: Password login is disabled for this account. Use OPAQUE login. (status 401)")

	headline, suggestions, ok := opaqueLoginGuidance(serverErr)
	if !ok {
		t.Fatal("OPAQUE refusal was not recognized")
	}
	if !strings.Contains(headline, "OPAQUE") {
		t.Fatalf("headline does not name OPAQUE: %q", headline)
	}
	joined := strings.Join(suggestions, " ")
	if !strings.Contains(joined, "agentsecrets init") {
		t.Fatalf("guidance does not offer a way forward: %q", joined)
	}

	if _, _, ok := opaqueLoginGuidance(errors.New("Login failed: [AUTH-402] API error: Invalid credentials (status 401)")); ok {
		t.Fatal("an ordinary bad-password error must keep the normal guidance")
	}
	if _, _, ok := opaqueLoginGuidance(nil); ok {
		t.Fatal("nil error must not produce guidance")
	}
}
