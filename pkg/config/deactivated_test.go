package config

import "testing"

// TestAccountDeactivationMarker pins the reworked WIP: a local deactivation
// hint survives logout and is cleared by a successful login (SetEmail) or by
// explicit reactivation. The server remains authoritative; this is guidance.
func TestAccountDeactivationMarker(t *testing.T) {
	tmpDir := t.TempDir()
	oldHome := HomeDirHook
	HomeDirHook = func() (string, error) { return tmpDir, nil }
	defer func() { HomeDirHook = oldHome }()

	if err := InitGlobalConfig(); err != nil {
		t.Fatal(err)
	}
	if IsAccountDeactivated() {
		t.Fatal("a fresh machine must not claim deactivation")
	}
	if err := SetAccountDeactivated(true); err != nil {
		t.Fatal(err)
	}
	if !IsAccountDeactivated() {
		t.Fatal("deactivation marker was not persisted")
	}
	if err := SetAccountDeactivated(false); err != nil {
		t.Fatal(err)
	}
	if IsAccountDeactivated() {
		t.Fatal("reactivation must clear the marker")
	}
	if err := SetAccountDeactivated(true); err != nil {
		t.Fatal(err)
	}
	if err := SetEmail("a@example.com"); err != nil {
		t.Fatal(err)
	}
	if IsAccountDeactivated() {
		t.Fatal("a successful login must clear a stale deactivation hint")
	}
}
