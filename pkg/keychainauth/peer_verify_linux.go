//go:build linux

package keychainauth

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// verifyDaemonPeer confirms the process on the other end of the socket is the
// installed daemon.
//
// A peer running as the same user is checked fully: its executable path and
// SHA-256 must match the installed binary, which blocks a same-user process
// that planted a socket to receive secrets.
//
// A peer running as a different user cannot have its /proc/<pid>/exe read by
// us, so the executable check is impossible there. That is also the legitimate
// shape of a system install, where the daemon runs as the keychain-auth
// service account or root. That peer is verified by account instead: a
// same-user attacker cannot fake a uid, so requiring root or the
// keychain-auth account still blocks the planted-socket case.
func verifyDaemonPeer(conn net.Conn, expectedPath, expectedHash string) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("daemon connection is not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("get socket fd: %w", err)
	}

	var peer *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		peer, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("read peer credentials: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("read peer credentials: %w", sockErr)
	}
	if peer == nil || peer.Pid <= 0 {
		return fmt.Errorf("daemon socket returned no peer PID")
	}

	if peer.Uid == uint32(os.Getuid()) {
		return verifySameUserPeer(peer, expectedPath, expectedHash)
	}
	return verifyServiceAccountPeer(peer.Uid)
}

// verifySameUserPeer performs the full executable path and hash check for a
// peer that runs with our credentials, where /proc/<pid>/exe is readable.
func verifySameUserPeer(peer *syscall.Ucred, expectedPath, expectedHash string) error {
	procExe := fmt.Sprintf("/proc/%d/exe", peer.Pid)
	peerPath, err := os.Readlink(procExe)
	if err != nil {
		return fmt.Errorf("resolve daemon executable: %w", err)
	}
	peerPath = strings.TrimSuffix(peerPath, " (deleted)")

	expected, err := filepath.EvalSymlinks(expectedPath)
	if err != nil {
		return fmt.Errorf("resolve expected daemon path: %w", err)
	}
	if filepath.Clean(peerPath) != filepath.Clean(expected) {
		return fmt.Errorf("daemon peer is %s, expected %s", peerPath, expected)
	}

	file, err := os.Open(procExe)
	if err != nil {
		return fmt.Errorf("read daemon executable: %w", err)
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return fmt.Errorf("hash daemon executable: %w", err)
	}
	got := "sha256:" + hex.EncodeToString(sum.Sum(nil))
	if !strings.EqualFold(got, expectedHash) {
		return fmt.Errorf("daemon binary hash %s does not match installed hash %s", got, expectedHash)
	}
	return nil
}

// verifyServiceAccountPeer accepts a peer that runs as root or as the
// keychain-auth service account. Anything else is a third process we cannot
// vouch for and is refused.
func verifyServiceAccountPeer(uid uint32) error {
	if uid == 0 {
		return nil
	}
	u, err := user.Lookup("keychain-auth")
	if err != nil {
		return fmt.Errorf("daemon peer runs as uid %d and the keychain-auth account could not be resolved: %w", uid, err)
	}
	kuid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return fmt.Errorf("keychain-auth account has an unparseable uid %q: %w", u.Uid, err)
	}
	if uid == uint32(kuid) {
		return nil
	}
	return fmt.Errorf("daemon peer runs as uid %d, expected root or the keychain-auth account (uid %s)", uid, u.Uid)
}
