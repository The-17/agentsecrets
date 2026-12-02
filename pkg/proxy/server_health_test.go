package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestHandleHealthRequiresInstanceToken is the F7 regression. Without the
// per-instance token from the 0600 PID file, /health must refuse, so a planted
// listener cannot masquerade as a running proxy.
func TestHandleHealthRequiresInstanceToken(t *testing.T) {
	s := &Server{Engine: &Engine{}}
	s.SetHealthToken("instance-token")

	cases := []struct {
		name   string
		token  string
		status int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong", "not-the-token", http.StatusUnauthorized},
		{"correct", "instance-token", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			if tc.token != "" {
				req.Header.Set(HealthTokenHeader, tc.token)
			}
			rec := httptest.NewRecorder()
			s.handleHealth(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
		})
	}
}

// TestHandleHealthRejectsWhenTokenUnset guards the fail-closed default. A server
// that never received a token must not accept an empty header as a match.
func TestHandleHealthRejectsWhenTokenUnset(t *testing.T) {
	s := &Server{Engine: &Engine{}}
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	s.handleHealth(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}
