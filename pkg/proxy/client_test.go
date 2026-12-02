package proxy

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestPIDFileRoundtrip(t *testing.T) {
	testPort := 9999
	token, err := WritePIDFile(testPort)
	if err != nil {
		t.Fatalf("WritePIDFile failed: %v", err)
	}
	defer RemovePIDFile()

	pid, _, port, gotToken, err := ReadPIDFile()
	if err != nil {
		t.Fatalf("ReadPIDFile failed: %v", err)
	}

	if pid != os.Getpid() {
		t.Errorf("expected PID %d, got %d", os.Getpid(), pid)
	}
	if port != testPort {
		t.Errorf("expected port %d, got %d", testPort, port)
	}
	if gotToken != token || token == "" {
		t.Errorf("health token = %q, want %q", gotToken, token)
	}
}

func TestIsProcessAliveSelf(t *testing.T) {
	if !IsProcessAlive(os.Getpid()) {
		t.Errorf("expected current process %d to be alive", os.Getpid())
	}
}

func TestIsProcessAliveNonExistent(t *testing.T) {
	// 999999 is typically a non-existent PID
	if IsProcessAlive(999999) {
		t.Errorf("expected PID 999999 to be dead")
	}
}

// healthMux serves /health and answers 200 only when the caller presents
// wantToken.
func healthMux(wantToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HealthTokenHeader) != wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	return mux
}

// startHealthListener binds a listener that answers /health only for wantToken
// and returns its port.
func startHealthListener(t *testing.T, wantToken string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on loopback: %v", err)
	}
	ts := &httptest.Server{Listener: ln, Config: &http.Server{Handler: healthMux(wantToken)}}
	ts.Start()
	t.Cleanup(ts.Close)
	return ln.Addr().(*net.TCPAddr).Port
}

func TestIsProxyRunningWithMockServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on loopback: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	token, err := WritePIDFile(port)
	if err != nil {
		t.Fatalf("WritePIDFile failed: %v", err)
	}
	defer RemovePIDFile()

	ts := &httptest.Server{Listener: ln, Config: &http.Server{Handler: healthMux(token)}}
	ts.Start()
	defer ts.Close()

	pid, gotPort, running := IsProxyRunning()
	if !running {
		t.Errorf("expected proxy to be recognized as running")
	}
	if pid != os.Getpid() {
		t.Errorf("expected PID %d, got %d", os.Getpid(), pid)
	}
	if gotPort != port {
		t.Errorf("expected port %d, got %d", port, gotPort)
	}
}

// TestIsProxyRunningRejectsUnauthenticatedListener is the F7 regression. A
// listener that squats the proxy port and answers 200 OK without the instance
// token must not be accepted, and there is no TCP-dial fallback that would.
func TestIsProxyRunningRejectsUnauthenticatedListener(t *testing.T) {
	port := startHealthListener(t, "the-real-token")
	if _, err := WritePIDFile(port); err != nil {
		t.Fatalf("WritePIDFile failed: %v", err)
	}
	defer RemovePIDFile()

	if _, _, running := IsProxyRunning(); running {
		t.Fatal("a planted listener without the instance token was accepted as the proxy")
	}
}

func TestIsProxyRunningNonDestructiveOnFailure(t *testing.T) {
	// Write a PID file with a port that is NOT listening
	fakePort := 54321
	if _, err := WritePIDFile(fakePort); err != nil {
		t.Fatalf("WritePIDFile failed: %v", err)
	}
	defer RemovePIDFile()

	_, _, running := IsProxyRunning()
	if running {
		t.Errorf("expected proxy to NOT be running on port %d", fakePort)
	}

	// Crucial invariant: IsProxyRunning must NOT delete the PID file on probe failure!
	path, _ := PIDFilePath()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Errorf("PID file was deleted by IsProxyRunning; read-only checks must never delete state")
	}
}
