package gateway

import (
	"errors"
	"testing"

	clierrors "github.com/The-17/agentsecrets/pkg/errors"
)

type fakeNetError struct {
	timeout bool
}

func (e fakeNetError) Error() string   { return "resolver unreachable" }
func (e fakeNetError) Timeout() bool   { return e.timeout }
func (e fakeNetError) Temporary() bool { return false }

// TestResolveErrorClassifiesNetworkFailure pins the production container case:
// an unreachable resolver is a network failure, not a rejected login.
func TestResolveErrorClassifiesNetworkFailure(t *testing.T) {
	got := clierrors.FromError(&ResolveError{
		Mode: ModeCloud,
		Msg:  "cloud resolution failed",
		Err:  fakeNetError{},
	}).Code
	if got != clierrors.ErrConnection {
		t.Fatalf("network failure code = %s, want %s", got, clierrors.ErrConnection)
	}
}

func TestResolveErrorClassifiesTimeout(t *testing.T) {
	got := clierrors.FromError(&ResolveError{
		Mode: ModeCloud,
		Msg:  "cloud resolution failed",
		Err:  fakeNetError{timeout: true},
	}).Code
	if got != clierrors.ErrConnectionTimeout {
		t.Fatalf("timeout code = %s, want %s", got, clierrors.ErrConnectionTimeout)
	}
}

func TestResolveErrorKeepsAuthDefault(t *testing.T) {
	got := clierrors.FromError(&ResolveError{
		Mode: ModeCloud,
		Msg:  "cloud resolution failed",
		Err:  errors.New("invalid token"),
	}).Code
	if got != clierrors.ErrUnauthorized {
		t.Fatalf("auth failure code = %s, want %s", got, clierrors.ErrUnauthorized)
	}
}

func TestResolveErrorPreservesExplicitCode(t *testing.T) {
	got := clierrors.FromError(&ResolveError{
		Mode: ModeCloud,
		Msg:  "quota exhausted",
		Code: clierrors.ErrUpgradeRequired,
		Err:  fakeNetError{},
	}).Code
	if got != clierrors.ErrUpgradeRequired {
		t.Fatalf("explicit code = %s, want %s", got, clierrors.ErrUpgradeRequired)
	}
}
