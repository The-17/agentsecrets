package proxy

import (
	"strings"
	"testing"
)

// TestMaskTokenNeverPassesThroughAgtPrefix guards F11: an "agt_" string must
// not be written to the audit trail verbatim just because of its prefix.
func TestMaskTokenNeverPassesThroughAgtPrefix(t *testing.T) {
	for _, token := range []string{
		"agt_1234567890abcdef",
		"agt_short",
		"eyJhbGciOiJIUzI1NiJ9.payload.signature",
	} {
		got := maskToken(token)
		if got == token {
			t.Fatalf("maskToken returned %q verbatim", token)
		}
		if strings.Contains(got, token) {
			t.Fatalf("maskToken still contains the input: %q", got)
		}
	}
	if got := maskToken(""); got != "" {
		t.Fatalf("empty token = %q, want empty", got)
	}
}
