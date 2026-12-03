package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/The-17/agentsecrets/pkg/config"
)

// HealthTokenHeader carries the per-instance token that proves a /health
// caller can read the 0600 PID file. It is not a user credential: any local
// process that can read the PID file is already trusted with proxy discovery.
const HealthTokenHeader = "X-AS-Health-Token"

// PIDFilePath returns the path to the proxy PID file (~/.agentsecrets/proxy.pid).
func PIDFilePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, ".agentsecrets", "proxy.pid"), nil
}

// WritePIDFile writes the current PID, start time, port and a fresh instance
// health token to the PID file. The token lets a client prove it is talking to
// the proxy instance named by the file before sending any session material.
func WritePIDFile(port int) (string, error) {
	token, err := GenerateSessionToken()
	if err != nil {
		return "", err
	}
	path, err := PIDFilePath()
	if err != nil {
		return "", err
	}
	data := fmt.Sprintf("%d\n%d\n%d\n%s", os.Getpid(), time.Now().Unix(), port, token)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		return "", err
	}
	return token, nil
}

// RemovePIDFile cleans up the PID file on shutdown.
func RemovePIDFile() {
	path, err := PIDFilePath()
	if err != nil {
		return
	}
	os.Remove(path)
}

// ReadPIDFile reads the PID, start time, port and instance health token from
// the PID file. A file without the token belongs to an older proxy and is
// treated as untrusted for discovery.
func ReadPIDFile() (pid int, startTime time.Time, port int, healthToken string, err error) {
	path, err := PIDFilePath()
	if err != nil {
		return 0, time.Time{}, 0, "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, time.Time{}, 0, "", err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 3 {
		return 0, time.Time{}, 0, "", fmt.Errorf("invalid PID file format")
	}
	if len(lines) >= 4 {
		healthToken = strings.TrimSpace(lines[3])
	}
	pid, err = strconv.Atoi(lines[0])
	if err != nil {
		return 0, time.Time{}, 0, "", fmt.Errorf("invalid PID: %w", err)
	}
	ts, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		return 0, time.Time{}, 0, "", fmt.Errorf("invalid timestamp: %w", err)
	}
	port, err = strconv.Atoi(lines[2])
	if err != nil {
		return 0, time.Time{}, 0, "", fmt.Errorf("invalid port: %w", err)
	}
	return pid, time.Unix(ts, 0), port, healthToken, nil
}

// HealthRequest builds an authenticated GET to /health on the running proxy.
// The token comes only from the 0600 PID file; there is no ambient credential.
func HealthRequest(port int) (*http.Request, error) {
	_, _, _, token, err := ReadPIDFile()
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, fmt.Errorf("PID file has no instance health token; restart the proxy")
	}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/health", port), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(HealthTokenHeader, token)
	return req, nil
}

// IsProxyRunning checks if a proxy process is alive AND responsive. It verifies
// the PID file, process liveness, and performs an authenticated /health check.
// A planted listener that merely answers 200 cannot impersonate the proxy, and
// there is deliberately no TCP-dial fallback.
// IMPORTANT: Read-only queries must NEVER delete the PID file on probe failure.
// Removing the PID file is strictly reserved for the server's own shutdown or
// explicit stop commands.
func IsProxyRunning() (pid int, port int, running bool) {
	pid, _, port, healthToken, err := ReadPIDFile()
	if err != nil || healthToken == "" {
		return 0, 0, false
	}
	if !IsProcessAlive(pid) {
		return 0, 0, false
	}

	req, err := HealthRequest(port)
	if err != nil {
		return 0, 0, false
	}
	healthClient := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := healthClient.Do(req)
	if err != nil {
		return 0, 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, false
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&health); err == nil && health.Status == "ok" {
		return pid, port, true
	}
	return 0, 0, false
}

// StartTransientProxy starts a proxy server in a background goroutine.
// Returns the port it's listening on and a listener/server close function.
func StartTransientProxy() (int, func(), error) {
	project, err := config.LoadProjectConfig()
	if err != nil || project.ProjectID == "" {
		return 0, nil, fmt.Errorf("no project configured — run 'agentsecrets init' first")
	}

	engine, err := NewEngine(project.ProjectID)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to initialize proxy engine: %w", err)
	}
	engine.Transient = true

	// Listen on a free TCP port
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, fmt.Errorf("failed to listen on a free port: %w", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	// Generate and write session token securely for the transient session
	sessionToken, err := GenerateSessionToken()
	if err != nil {
		listener.Close()
		return 0, nil, fmt.Errorf("failed to generate session token: %w", err)
	}
	// The keyring slot is shared with a long-running daemon. Remember what was
	// there and put it back on close; without this, a transient call changed the
	// process-wide session credential and made every later call 401.
	previousToken, _ := ReadSessionToken()
	if err := WriteSessionToken(sessionToken); err != nil {
		listener.Close()
		return 0, nil, fmt.Errorf("failed to write session token: %w", err)
	}

	server := NewServer(port, engine)
	server.SetSessionToken(sessionToken)

	httpServer := newProxyHTTPServer(server.mux)

	go func() {
		_ = httpServer.Serve(listener)
	}()

	closeFunc := func() {
		if engine.Audit != nil {
			_ = engine.Audit.SyncUnpushedLogs()
		}
		// Graceful shutdown drains the in-flight request (the response may still
		// be streaming) instead of dropping it as httpServer.Close would.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		_ = listener.Close()
		if err := WriteSessionToken(previousToken); err != nil {
			fmt.Fprintf(os.Stderr, "warning: transient proxy could not restore the previous session token: %v\n", err)
		}
	}

	return port, closeFunc, nil
}

// CallViaProxy sends a request to the running proxy server or starts a transient one if none is running.
// Injection header names. A style with a target carries "target=SECRET_KEY" in
// the header VALUE, because Go canonicalises header NAMES on both sides of the
// wire and that silently rewrote targets ("channel" became "Channel", and a
// hyphen became a dot). Values are passed through verbatim.
const (
	hdrInjectBearer = "X-AS-Inject-Bearer"
	hdrInjectBasic  = "X-AS-Inject-Basic"
	hdrInjectHeader = "X-AS-Inject-Header"
	hdrInjectQuery  = "X-AS-Inject-Query"
	hdrInjectBody   = "X-AS-Inject-Body"
	hdrInjectForm   = "X-AS-Inject-Form"
)

// applyInjections writes every injection to h. Styles without a target use a
// bare header. Styles with a target are repeatable and encode the target in the
// value so case and punctuation survive the trip.
func applyInjections(h http.Header, injections []Injection) {
	for _, inj := range injections {
		switch inj.Style {
		case "bearer":
			h.Set(hdrInjectBearer, inj.SecretKey)
		case "basic":
			h.Set(hdrInjectBasic, inj.SecretKey)
		case "header":
			h.Add(hdrInjectHeader, inj.Target+"="+inj.SecretKey)
		case "query":
			h.Add(hdrInjectQuery, inj.Target+"="+inj.SecretKey)
		case "body":
			h.Add(hdrInjectBody, inj.Target+"="+inj.SecretKey)
		case "form":
			h.Add(hdrInjectForm, inj.Target+"="+inj.SecretKey)
		}
	}
}

func CallViaProxy(req CallRequest) (*CallResult, error) {
	_, port, running := IsProxyRunning()
	var closeFunc func()
	var err error

	if !running {
		var transPort int
		transPort, closeFunc, err = StartTransientProxy()
		if err != nil {
			return nil, fmt.Errorf("failed to start transient proxy: %w", err)
		}
		port = transPort
	}

	if closeFunc != nil {
		defer closeFunc()
	}

	proxyURL := fmt.Sprintf("http://127.0.0.1:%d/proxy", port)

	// Build HTTP request to the local proxy
	httpReq, err := http.NewRequest(req.Method, proxyURL, bytes.NewReader(req.Body))
	if err != nil {
		return nil, fmt.Errorf("failed to build proxy request: %w", err)
	}

	// Add pre-shared session token
	sessionToken, err := ReadSessionToken()
	if err == nil && sessionToken != "" {
		httpReq.Header.Set("X-AS-Session-Token", sessionToken)
	}

	// Add proxy headers
	httpReq.Header.Set("X-AS-Target-URL", req.TargetURL)
	if req.Method != "" {
		httpReq.Header.Set("X-AS-Method", req.Method)
	}
	if req.AgentID != "" {
		httpReq.Header.Set("X-AS-Agent-ID", req.AgentID)
	}

	// Pass token if we have it
	agentToken := req.AgentToken
	if agentToken == "" {
		agentToken = os.Getenv("AS_AGENT_TOKEN")
	}
	if agentToken != "" {
		httpReq.Header.Set("X-AS-Agent-Token", agentToken)
	}

	// Add injections
	applyInjections(httpReq.Header, req.Injections)

	// Forward the caller-declared Expected context (item 1) so the daemon-enforced
	// assertion inside ExecuteCtx can fail the call closed on a context mismatch.
	if req.Expected != nil {
		if req.Expected.Workspace != "" {
			httpReq.Header.Set("X-AS-Expected-Workspace", req.Expected.Workspace)
		}
		if req.Expected.Project != "" {
			httpReq.Header.Set("X-AS-Expected-Project", req.Expected.Project)
		}
		if req.Expected.Environment != "" {
			httpReq.Header.Set("X-AS-Expected-Env", req.Expected.Environment)
		}
	}

	// Add other non-AS headers
	for k, v := range req.Headers {
		if !strings.HasPrefix(strings.ToLower(k), "x-as-") {
			httpReq.Header.Set(k, v)
		}
	}

	client := &http.Client{
		Timeout: 60 * time.Second,
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to proxy: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response from proxy: %w", err)
	}

	// Build CallResult
	resultHeaders := make(map[string][]string)
	for k, v := range resp.Header {
		resultHeaders[k] = v
	}

	return &CallResult{
		StatusCode: resp.StatusCode,
		Headers:    resultHeaders,
		Body:       respBody,
	}, nil
}
