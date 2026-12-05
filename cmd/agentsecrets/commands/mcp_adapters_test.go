package commands

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMCPClientWrappersUseCorrectShapes(t *testing.T) {
	entry := mcpServerEntry()
	cases := []struct {
		name string
		wrap func(map[string]interface{}) map[string]interface{}
		key  string
	}{
		{"opencode", wrapOpenCode, "mcp"},
		{"vscode", wrapVSCode, "servers"},
		{"windsurf", wrapMCPServers, "mcpServers"},
		{"cline", wrapMCPServers, "mcpServers"},
		{"zed", wrapZed, "context_servers"},
		{"claude", wrapMCPServers, "mcpServers"},
		{"cursor", wrapMCPServers, "mcpServers"},
	}
	for _, tc := range cases {
		wrapped := tc.wrap(entry)
		if _, ok := wrapped[tc.key]; !ok {
			t.Fatalf("%s wrapper missing %q", tc.name, tc.key)
		}
		if _, err := json.Marshal(wrapped); err != nil {
			t.Fatalf("%s wrapper is not JSON serializable: %v", tc.name, err)
		}
	}
}

func TestPrintMCPClientConfigRejectsUnknownClient(t *testing.T) {
	if _, err := printMCPClientConfig("unknown", mcpServerEntry()); err == nil {
		t.Fatal("unknown client must fail")
	}
}

func TestWriteMCPClientConfigPreservesOtherKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"other":"keep"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeMCPClientConfig(path, wrapMCPServers, mcpServerEntry()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["other"] != "keep" {
		t.Fatal("existing config key was lost")
	}
	if _, ok := cfg["mcpServers"]; !ok {
		t.Fatal("mcpServers was not added")
	}
}
