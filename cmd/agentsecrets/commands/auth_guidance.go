package commands

import (
	"fmt"
	"strings"

	"github.com/The-17/agentsecrets/pkg/ui"
)

// errAuthNotCompleted is returned when an interactive signup or login step did
// not authenticate the user. The specific reason has already been rendered, so
// the error is silent to avoid a second render; it only carries a non-zero exit
// code. Returning nil here (the previous behaviour) let `init` fall through into
// project setup after a failed signup, which is the bug this guards against.
func errAuthNotCompleted() error {
	return &ExitError{Code: 1, Silent: true}
}

// renderAuthFailure explains why an auth step failed and always returns a
// non-zero error. It must never report success: a caller that treats a failed
// signup or login as done will keep going with no account behind it. Failures
// are expected outcomes here, so they are rendered plainly instead of through the
// generic "[ERR-999] unexpected error" banner.
func renderAuthFailure(prefix string, err error, suggestions ...string) error {
	headline, extra, ok := opaqueLoginGuidance(err)
	if !ok {
		headline, extra, ok = authServerErrorGuidance(err)
	}
	if ok {
		ui.Error(headline)
		for _, s := range extra {
			ui.Info("  • " + s)
		}
		return errAuthNotCompleted()
	}

	ui.Error(fmt.Sprintf("%s: %v", prefix, err))
	if len(suggestions) > 0 {
		fmt.Println()
		for _, s := range suggestions {
			ui.Info("  • " + s)
		}
	}
	return errAuthNotCompleted()
}

// opaqueLoginGuidance recognizes the server refusing password sign-in for an
// OPAQUE-enrolled account. This version of the CLI has no OPAQUE client, so the
// account genuinely cannot sign in here. Saying that plainly, with the way
// forward, is the fix for the generic [ERR-999] this used to produce. We do not
// add a password fallback: that would defeat the point of OPAQUE enrollment.
func opaqueLoginGuidance(err error) (headline string, suggestions []string, ok bool) {
	if err == nil {
		return "", nil, false
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "password login is disabled") && !strings.Contains(msg, "use opaque login") {
		return "", nil, false
	}
	return "This account signs in with OPAQUE, which this version of the CLI does not support.", []string{
		"The server refused password sign-in for this account on purpose. Your password was not accepted.",
		"Sign in with an account that has not enrolled in OPAQUE, or run 'agentsecrets init' to create a new account.",
		"OPAQUE sign-in is available in the next major version of the CLI.",
	}, true
}

// authServerErrorGuidance recognizes a server-side or edge failure. Telling a
// user to "check your email syntax" after a Cloudflare 502 is wrong and wastes
// their time, because nothing about their input caused it.
func authServerErrorGuidance(err error) (headline string, suggestions []string, ok bool) {
	if err == nil {
		return "", nil, false
	}
	msg := strings.ToLower(err.Error())
	markers := []string{
		"status 500", "status 502", "status 503", "status 504",
		"status 520", "status 521", "status 522", "status 523", "status 524",
		"invalid or incomplete response", "cloudflare",
		"connection refused", "connection reset", "no such host",
		"network is unreachable", "i/o timeout", "dial tcp",
	}
	matched := false
	for _, m := range markers {
		if strings.Contains(msg, m) {
			matched = true
			break
		}
	}
	if !matched {
		return "", nil, false
	}
	return "The AgentSecrets service could not be reached right now. Nothing was saved on your machine.", []string{
		"This is a server-side problem, not a problem with your email or password.",
		"Try again in a moment.",
		"If it keeps happening, contact engineering@theseventeen.co.",
	}, true
}
