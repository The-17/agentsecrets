package commands

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/The-17/agentsecrets/pkg/keychainauth"
)

func TestMCPConfigMentionsAgentSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	if err := os.WriteFile(path, []byte(`{"mcp":{"agentsecrets":{"type":"local"}}}`), 0644); err != nil {
		t.Fatal(err)
	}
	if !mcpConfigMentionsAgentSecrets(path) {
		t.Fatal("configured client was not detected")
	}
	other := filepath.Join(dir, "other.json")
	if err := os.WriteFile(other, []byte(`{"mcp":{"unrelated":{}}}`), 0644); err != nil {
		t.Fatal(err)
	}
	if mcpConfigMentionsAgentSecrets(other) {
		t.Fatal("unconfigured client was detected")
	}
	if mcpConfigMentionsAgentSecrets(filepath.Join(dir, "missing.json")) {
		t.Fatal("missing config must not count as configured")
	}
}

func TestAppendMCPCheckAddsActionableFinding(t *testing.T) {
	report := &keychainauth.Report{}
	appendMCPCheck(report)
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(report.Findings))
	}
	if report.Findings[0].Status != keychainauth.StatusOK && report.Findings[0].Status != keychainauth.StatusWarn {
		t.Fatalf("unexpected MCP finding status: %s", report.Findings[0].Status)
	}
	if report.Findings[0].Status == keychainauth.StatusWarn && report.Findings[0].Remedy == "" {
		t.Fatal("unconfigured MCP must include a remedy")
	}
}
