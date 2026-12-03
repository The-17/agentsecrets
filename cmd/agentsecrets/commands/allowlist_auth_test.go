package commands

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/The-17/agentsecrets/pkg/auth"
	"github.com/The-17/agentsecrets/pkg/errors"
	"github.com/The-17/agentsecrets/pkg/keychainauth"
	"github.com/The-17/agentsecrets/pkg/ui"
)

// TestWrongAllowlistPasswordRendersAsAuthFailure pins the wrong-password path
// on `workspace allowlist add`. It used to render as [ERR-999] "unexpected
// error", which gives the user no useful next step. The failure must be
// classified AUTH-401 and rendered with the local-password remedy.
func TestWrongAllowlistPasswordRendersAsAuthFailure(t *testing.T) {
	keychainauth.SetupTestStub()
	defer keychainauth.TeardownTestStub()

	if err := auth.StorePasswordVerifier("the-correct-password"); err != nil {
		t.Fatal(err)
	}
	err := checkLocalPassword("a-wrong-password")
	if err == nil {
		t.Fatal("a wrong password must fail")
	}
	if got := errors.FromError(err).Code; got != errors.ErrUnauthorized {
		t.Fatalf("error code = %s, want %s", got, errors.ErrUnauthorized)
	}

	old := os.Stdout
	r, w, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatal(pipeErr)
	}
	os.Stdout = w
	ui.ErrorWithSuggestions(err)
	w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	if strings.Contains(out, "[ERR-999]") {
		t.Fatalf("wrong password rendered as an unexpected error:\n%s", out)
	}
	for _, want := range []string{"[AUTH-401]", "incorrect password", "signed in with on this machine"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing %q:\n%s", want, out)
		}
	}
}
