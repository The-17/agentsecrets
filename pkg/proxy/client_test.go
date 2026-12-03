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
	if token == "" || gotToken != token {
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

// startHealthListener serves the proxy health envelope only to callers that
// present wantToken. It returns the bound port and closes on test cleanup.
func startHealthListener(t *testing.T, wantToken string) int {
	t.Helper()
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

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on loopback: %v", err)
	}
	ts := &httptest.Server{
		Listener: listener,
		Config:   &http.Server{Handler: mux},
	}
	ts.Start()
	t.Cleanup(ts.Close)
	return listener.Addr().(*net.TCPAddr).Port
}

func TestIsProxyRunningWithMockServer(t *testing.T) {
	// The server knows the token only after the PID file is written. Reserve
	// a listener first, write the file, then start serving with that token.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	token, err := WritePIDFile(port)
	if err != nil {
		t.Fatalf("WritePIDFile failed: %v", err)
	}
	defer RemovePIDFile()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HealthTokenHeader) != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	ts := &httptest.Server{Listener: listener, Config: &http.Server{Handler: mux}}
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

// TestIsProxyRunningRejectsWrongHealthToken is the F7 regression: a planted
// listener that answers the health envelope but cannot read the 0600 PID file
// must not be accepted as this proxy instance.
func TestIsProxyRunningRejectsWrongHealthToken(t *testing.T) {
	port := startHealthListener(t, "the-real-instance-token")
	if _, err := WritePIDFile(port); err != nil {
		t.Fatal(err)
	}
	defer RemovePIDFile()

	if _, _, running := IsProxyRunning(); running {
		t.Error("a listener with the wrong health token must not be reported as the proxy")
	}
}

func TestIsProxyRunningRejectsBareTCPListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, err := WritePIDFile(listener.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	defer RemovePIDFile()

	if _, _, running := IsProxyRunning(); running {
		t.Error("a listener without the proxy health envelope must not be reported as the proxy")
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
