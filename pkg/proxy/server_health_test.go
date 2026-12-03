package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHealthRequiresInstanceToken pins the /health boundary: daemon state is
// only returned to a caller holding the per-instance token from the PID file.
func TestHealthRequiresInstanceToken(t *testing.T) {
	s := &Server{Engine: &Engine{}, healthToken: "instance-token-123"}

	for _, tc := range []struct {
		name   string
		token  string
		status int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong", "not-the-token", http.StatusUnauthorized},
		{"correct", "instance-token-123", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			if tc.token != "" {
				req.Header.Set(HealthTokenHeader, tc.token)
			}
			rec := httptest.NewRecorder()
			s.handleHealth(rec, req)

			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status == http.StatusOK {
				if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
					t.Fatalf("health response missing status envelope: %q", rec.Body.String())
				}
			} else if strings.Contains(rec.Body.String(), "revoked_ids") {
				t.Fatal("an unauthenticated health response leaked daemon state")
			}
		})
	}
}
