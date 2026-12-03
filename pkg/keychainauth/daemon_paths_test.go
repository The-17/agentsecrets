package keychainauth

import (
	"runtime"
	"strings"
	"testing"
)

// TestDaemonPathResolverIsSingleSource pins finding 15: callers that promote
// or locate the daemon must derive their paths from candidateDaemonPaths,
// not from separate hard-coded lists.
func TestDaemonPathResolverIsSingleSource(t *testing.T) {
	paths := candidateDaemonPaths()
	if len(paths) == 0 {
		t.Fatal("candidateDaemonPaths returned no paths")
	}
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if seen[p] {
			t.Fatalf("candidateDaemonPaths contains duplicate %q", p)
		}
		seen[p] = true
	}

	if runtime.GOOS != "linux" {
		return
	}
	system := systemDaemonPaths()
	if len(system) == 0 {
		t.Fatal("systemDaemonPaths returned no paths on Linux")
	}
	for _, p := range system {
		if !strings.HasPrefix(p, "/usr/") {
			t.Errorf("system path %q is outside /usr", p)
		}
		if !seen[p] {
			t.Errorf("system path %q is not part of the main resolver", p)
		}
	}
}
