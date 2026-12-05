package commands

import (
	"net/http"
	"testing"

	"github.com/The-17/agentsecrets/pkg/gateway"
)

func TestIsAllowlistBlockOnlyMatchesAllowlistDenials(t *testing.T) {
	allowlist := &gateway.CallResult{StatusCode: http.StatusForbidden, Body: []byte(`{"error":"domain_not_in_allowlist"}`)}
	if !isAllowlistBlock(allowlist) {
		t.Fatal("allowlist denial was not recognized")
	}
	empty := &gateway.CallResult{StatusCode: http.StatusForbidden, Body: []byte(`{"error":"empty_allowlist"}`)}
	if !isAllowlistBlock(empty) {
		t.Fatal("empty allowlist denial was not recognized")
	}
	cases := []*gateway.CallResult{
		{StatusCode: http.StatusForbidden, Body: []byte(`{"error":"capability_denied"}`)},
		{StatusCode: http.StatusBadGateway},
		nil,
	}
	for _, result := range cases {
		if isAllowlistBlock(result) {
			t.Fatalf("non-allowlist result was treated as allowlist block: %+v", result)
		}
	}
}

func TestTargetHostDropsUserInfoAndPath(t *testing.T) {
	if got := targetHost("https://user:pass@api.example.com:8443/v1/charge?x=1"); got != "api.example.com" {
		t.Fatalf("targetHost = %q, want api.example.com", got)
	}
	if got := targetHost("not a url"); got != "" {
		t.Fatalf("invalid URL returned %q", got)
	}
}
