package commands

import (
	"errors"
	"testing"
)

// TestRenderAuthFailureNeverReportsSuccess is the regression for the VM run
// where a Cloudflare 502 during signup printed an error and then `init` went on
// to initialise the project as if an account existed. A failed auth step must
// always return a non-nil, non-zero, silent error so `init` stops.
func TestRenderAuthFailureNeverReportsSuccess(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"opaque refusal", errors.New("Signup failed: [AUTH-402] API error: Password login is disabled for this account. Use OPAQUE login. (status 401)")},
		{"cloudflare 502", errors.New("signup: API call failed: API error: The origin web server returned an invalid or incomplete response to Cloudflare. (status 502)")},
		{"bad credentials", errors.New("API error: Invalid credentials (status 401)")},
		{"network", errors.New("dial tcp 1.2.3.4:443: i/o timeout")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := renderAuthFailure("Signup failed", tc.err, "a suggestion")
			if got == nil {
				t.Fatal("a failed signup must return an error, not nil")
			}
			var ee *ExitError
			if !errors.As(got, &ee) {
				t.Fatalf("want *ExitError, got %T", got)
			}
			if !ee.Silent {
				t.Fatal("the message was already rendered; the error must be silent")
			}
			if ee.Code == 0 {
				t.Fatal("a failed signup must exit non-zero")
			}
		})
	}
}

// TestAuthServerErrorGuidance pins the honest message for a 5xx: it must not
// fall through to "check your email syntax", which blames the user for an
// outage.
func TestAuthServerErrorGuidance(t *testing.T) {
	headline, suggestions, ok := authServerErrorGuidance(errors.New("API error: cloudflare returned 502 (status 502)"))
	if !ok {
		t.Fatal("a 502 must be recognized as a server-side failure")
	}
	if headline == "" || len(suggestions) == 0 {
		t.Fatal("server-side guidance needs a headline and at least one suggestion")
	}

	if _, _, ok := authServerErrorGuidance(errors.New("API error: Invalid credentials (status 401)")); ok {
		t.Fatal("a 401 is a credentials problem, not a server outage")
	}
	if _, _, ok := authServerErrorGuidance(errors.New("dial tcp 127.0.0.1:1: connect: connection refused")); !ok {
		t.Fatal("a refused connection must be reported as unreachable, not as a bad email")
	}
	if _, _, ok := authServerErrorGuidance(nil); ok {
		t.Fatal("nil error must not produce guidance")
	}
}
