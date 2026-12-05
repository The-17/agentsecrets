package commands

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// mcpClient describes one agent client's config path and JSON shape. The
// bridge entry is shared; only the envelope differs between clients.
type mcpClient struct {
	name string
	path func() string
	wrap func(map[string]interface{}) map[string]interface{}
}

func mcpEntryCommand(entry map[string]interface{}) []string {
	command, _ := entry["command"].(string)
	args, _ := entry["args"].([]string)
	out := []string{command}
	out = append(out, args...)
	return out
}

func mcpEntryEnv(entry map[string]interface{}) map[string]string {
	env, _ := entry["env"].(map[string]string)
	return env
}

func wrapMCPServers(entry map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{"mcpServers": map[string]interface{}{"agentsecrets": entry}}
}

func wrapVSCode(entry map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{"servers": map[string]interface{}{"agentsecrets": entry}}
}

func wrapOpenCode(entry map[string]interface{}) map[string]interface{} {
	server := map[string]interface{}{
		"type":    "local",
		"command": mcpEntryCommand(entry),
	}
	if env := mcpEntryEnv(entry); len(env) > 0 {
		server["environment"] = env
	}
	return map[string]interface{}{"mcp": map[string]interface{}{"agentsecrets": server}}
}

func wrapZed(entry map[string]interface{}) map[string]interface{} {
	server := map[string]interface{}{"command": map[string]interface{}{
		"command": mcpEntryCommand(entry)[0],
		"args":    mcpEntryCommand(entry)[1:],
	}}
	return map[string]interface{}{"context_servers": map[string]interface{}{"agentsecrets": server}}
}

func configHome() string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config")
}

func mcpClients() []mcpClient {
	home, _ := os.UserHomeDir()
	config := configHome()
	return []mcpClient{
		{"opencode", func() string { return filepath.Join(config, "opencode", "opencode.json") }, wrapOpenCode},
		{"vscode", func() string { return filepath.Join(home, ".vscode", "mcp.json") }, wrapVSCode},
		{"windsurf", func() string { return filepath.Join(home, ".codeium", "windsurf", "mcp_config.json") }, wrapMCPServers},
		{"cline", func() string { return filepath.Join(home, ".cline", "mcp_settings.json") }, wrapMCPServers},
		{"zed", func() string { return filepath.Join(config, "zed", "settings.json") }, wrapZed},
		{"claude", claudeConfigPath, wrapMCPServers},
		{"cursor", cursorConfigPath, wrapMCPServers},
	}
}

// writeMCPClientConfig merges one agent client's config without disturbing
// other keys. It only runs for clients the user actually has installed.
func writeMCPClientConfig(path string, wrap func(map[string]interface{}) map[string]interface{}, entry map[string]interface{}) error {
	if path == "" {
		return fmt.Errorf("no config path")
	}
	parent := filepath.Dir(path)
	if _, err := os.Stat(parent); err != nil {
		return fmt.Errorf("client is not installed: %w", err)
	}

	cfg := make(map[string]interface{})
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return fmt.Errorf("existing config is invalid JSON: %w", err)
		}
	}
	for key, value := range wrap(entry) {
		cfg[key] = value
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func printMCPClientConfig(client string, entry map[string]interface{}) ([]byte, error) {
	for _, c := range mcpClients() {
		if c.name == client {
			data, err := json.MarshalIndent(c.wrap(entry), "", "  ")
			if err != nil {
				return nil, err
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("unknown MCP client %q", client)
}
