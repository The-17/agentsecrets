package commands

import (
	"strings"

	"github.com/The-17/agentsecrets/pkg/errors"
	"github.com/The-17/agentsecrets/pkg/ui"
)

// errAuthNotCompleted is returned when an interactive signup or login step did
// not authenticate the user. The specific reason has already been rendered, so
// the error is silent to avoid a second render; it only carries a non-zero exit
// code. Returning nil here used to let `init` fall through into project setup,
// which printed success with no account behind it.
func errAuthNotCompleted() error {
	return &ExitError{Code: 1, Silent: true}
}

// renderAuthFailure explains why an auth step failed and always returns a
// non-nil error. A server or network failure is rendered plainly here: telling
// a user to check their email syntax after an edge 502 blames them for an
// outage they did not cause.
func renderAuthFailure(prefix string, err error, suggestions ...string) error {
	if headline, extra, ok := authServerErrorGuidance(err); ok {
		ui.Error(headline)
		for _, s := range extra {
			ui.Info("  • " + s)
		}
		return errAuthNotCompleted()
	}
	return errors.WithSuggestions(errors.FromError(err).Code, prefix, err, suggestions...)
}

// authServerErrorGuidance recognizes a server-side or edge failure. It must not
// fire for a bad password: that is a credentials problem with different advice.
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

