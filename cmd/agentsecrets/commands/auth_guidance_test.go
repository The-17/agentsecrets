package commands

import (
	stderrors "errors"
	"testing"
)

// TestRenderAuthFailureNeverReportsSuccess pins the regression where a failed
// signup rendered an error and `init` still went on to initialise the project.
// Every failed auth step must return a non-nil error; server-side failures are
// rendered here and returned as a silent non-zero ExitError.
func TestRenderAuthFailureNeverReportsSuccess(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantSilent bool
	}{
		{"cloudflare 502", stderrors.New("signup: API call failed: API error: The origin web server returned an invalid or incomplete response to Cloudflare. (status 502)"), true},
		{"network", stderrors.New("dial tcp 1.2.3.4:443: i/o timeout"), true},
		{"bad credentials", stderrors.New("API error: Invalid credentials (status 401)"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := renderAuthFailure("Signup failed", tc.err, "a suggestion")
			if got == nil {
				t.Fatal("a failed signup must return an error, not nil")
			}
			var ee *ExitError
			if !stderrors.As(got, &ee) {
				if tc.wantSilent {
					t.Fatalf("want *ExitError for a server failure, got %T", got)
				}
				return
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

// TestAuthServerErrorGuidance pins the honest message for an outage: it must
// not fall through to "check your email syntax", which blames the user.
func TestAuthServerErrorGuidance(t *testing.T) {
	headline, suggestions, ok := authServerErrorGuidance(stderrors.New("API error: cloudflare returned 502 (status 502)"))
	if !ok {
		t.Fatal("a 502 must be recognized as a server-side failure")
	}
	if headline == "" || len(suggestions) == 0 {
		t.Fatal("server-side guidance needs a headline and at least one suggestion")
	}

	if _, _, ok := authServerErrorGuidance(stderrors.New("API error: Invalid credentials (status 401)")); ok {
		t.Fatal("a 401 is a credentials problem, not a server outage")
	}
	if _, _, ok := authServerErrorGuidance(stderrors.New("dial tcp 127.0.0.1:1: connect: connection refused")); !ok {
		t.Fatal("a refused connection must be reported as unreachable, not as a bad email")
	}
	if _, _, ok := authServerErrorGuidance(nil); ok {
		t.Fatal("nil error must not produce guidance")
	}
}
