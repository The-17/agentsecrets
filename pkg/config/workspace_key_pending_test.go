package config

import (
	"strings"
	"testing"

	"github.com/The-17/agentsecrets/pkg/keychainauth"
)

// TestMissingWorkspaceKeyFailsClosed pins finding 8: an accepted invitation
// whose key is still pending cannot silently resolve secrets. The lookup must
// fail with a remedy instead of only warning at accept time.
func TestMissingWorkspaceKeyFailsClosed(t *testing.T) {
	tmpDir := t.TempDir()
	oldHome := HomeDirHook
	HomeDirHook = func() (string, error) { return tmpDir, nil }
	defer func() { HomeDirHook = oldHome }()

	keychainauth.SetupTestStub()
	defer keychainauth.TeardownTestStub()

	// No cross-test cache: each test owns its own keyring stub.
	cachedWorkspaceKeysMu.Lock()
	cachedWorkspaceKeys = make(map[string][]byte)
	cachedWorkspaceKeysMu.Unlock()

	if err := InitGlobalConfig(); err != nil {
		t.Fatal(err)
	}
	cfg := &GlobalConfig{
		Email:               "member@example.com",
		SelectedWorkspaceID: "ws-pending",
		Workspaces: map[string]WorkspaceCacheEntry{
			"ws-pending": {Name: "Pending Workspace", Type: "shared"},
		},
	}
	if err := SaveGlobalConfig(cfg); err != nil {
		t.Fatal(err)
	}

	key, err := GetWorkspaceKey("ws-pending")
	if err == nil {
		t.Fatalf("a pending workspace key must fail closed, got %q", key)
	}
	msg := err.Error()
	for _, want := range []string{"no key for workspace", "workspace invite", "workspace refresh"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error missing %q: %s", want, msg)
		}
	}
}
