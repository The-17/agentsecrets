//go:build linux

package keychainauth

import (
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
)

func TestVerifyDaemonPeerAcceptsInstalledBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		t.Fatal(err)
	}
	want, err := computeHash(self)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	if err := verifyDaemonPeer(client, self, want); err != nil {
		t.Fatalf("peer verification failed: %v", err)
	}
	if err := verifyDaemonPeer(client, self, "sha256:0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("a wrong expected hash must fail")
	}
	if err := verifyDaemonPeer(client, filepath.Join(t.TempDir(), "missing"), want); err == nil {
		t.Fatal("a missing expected path must fail")
	}
}

// TestVerifyServiceAccountPeer is the system-install regression. A daemon that
// runs as root or as the keychain-auth account must be accepted, and any other
// user must be refused, because /proc/<pid>/exe is unreadable across users.
func TestVerifyServiceAccountPeer(t *testing.T) {
	if err := verifyServiceAccountPeer(0); err != nil {
		t.Fatalf("root daemon must be accepted: %v", err)
	}

	u, lookupErr := user.Lookup("keychain-auth")
	if lookupErr != nil {
		// Without a service account on this machine every non-root uid must fail.
		if err := verifyServiceAccountPeer(424242); err == nil {
			t.Fatal("a non-root peer must be refused when no service account exists")
		}
		return
	}
	kuid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		t.Fatalf("service account uid %q must parse: %v", u.Uid, err)
	}
	if err := verifyServiceAccountPeer(uint32(kuid)); err != nil {
		t.Fatalf("keychain-auth daemon must be accepted: %v", err)
	}
	if kuid+1 != 0 {
		if err := verifyServiceAccountPeer(uint32(kuid + 1)); err == nil {
			t.Fatalf("uid %d must be refused", kuid+1)
		}
	}
}
