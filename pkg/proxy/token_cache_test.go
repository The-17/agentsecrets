package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/The-17/agentsecrets/pkg/api"
	"github.com/The-17/agentsecrets/pkg/keychainauth"
	"github.com/The-17/agentsecrets/pkg/keyring"
)

// offlineTestClient returns a client whose validation endpoint is always a
// 5xx, which is the branch that exercises the local keyring fallback.
func offlineTestClient(t *testing.T) *api.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	return api.NewClientWithURL(srv.URL, func() string { return "" })
}

// TestOfflineFallbackIsBoundedAndScoped pins F12: a cached token may be used
// offline only until its last successful online validation expires, and it
// keeps the scope that was validated instead of passing every scope check.
func TestOfflineFallbackIsBoundedAndScoped(t *testing.T) {
	keychainauth.SetupTestStub()
	defer keychainauth.TeardownTestStub()

	const agent = "offline-agent"
	const token = "offline-token"
	if err := keyring.SetAgentToken(agent, token); err != nil {
		t.Fatal(err)
	}
	if err := keyring.SetAgentCapabilities(agent, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	validatedAt := time.Now().UTC().Add(-1 * time.Hour)
	if err := keyring.SetAgentValidation(agent, keyring.AgentValidation{
		ValidatedAt: validatedAt,
		WorkspaceID: "ws-1",
		ProjectID:   "proj-1",
		Environment: "production",
	}); err != nil {
		t.Fatal(err)
	}

	tc := NewTokenCache(5 * time.Minute)
	cached, err := tc.Validate(token, offlineTestClient(t))
	if err != nil {
		t.Fatalf("fresh offline fallback should work: %v", err)
	}
	if !cached.Offline {
		t.Fatal("offline fallback must be labelled offline")
	}
	if cached.WorkspaceID != "ws-1" || cached.ProjectID != "proj-1" || cached.Environment != "production" {
		t.Fatalf("offline scope lost: %+v", cached)
	}
	if !cached.ValidatedAt.Equal(validatedAt) {
		t.Fatalf("ValidatedAt = %v, want the online validation time %v", cached.ValidatedAt, validatedAt)
	}

	// A long outage must not extend the window just because the call retried.
	if err := keyring.SetAgentValidation(agent, keyring.AgentValidation{
		ValidatedAt: time.Now().UTC().Add(-OfflineMaxAge - time.Hour),
		WorkspaceID: "ws-1",
	}); err != nil {
		t.Fatal(err)
	}
	tc2 := NewTokenCache(5 * time.Minute)
	if _, err := tc2.Validate(token, offlineTestClient(t)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired offline validation must be refused, got %v", err)
	}
}

// TestResolveIdentityLabelsOfflineToken makes the audit attribution explicit:
// an offline fallback is not reported as a freshly issued identity.
func TestResolveIdentityLabelsOfflineToken(t *testing.T) {
	tc := NewTokenCache(5 * time.Minute)
	tc.tokens["offline-token"] = &CachedToken{
		TokenID:     "cached_offline-agent",
		AgentName:   "offline-agent",
		WorkspaceID: "ws-1",
		ValidatedAt: time.Now(),
		Offline:     true,
	}
	e := &Engine{TokenCache: tc, WorkspaceID: "ws-1"}

	res := e.resolveIdentity(CallRequest{AgentToken: "offline-token"})
	if res.Outcome != identityOK {
		t.Fatalf("outcome = %v, want identityOK", res.Outcome)
	}
	if res.ResolvedIdentityLevel != "offline" {
		t.Fatalf("identity level = %q, want offline", res.ResolvedIdentityLevel)
	}
}
