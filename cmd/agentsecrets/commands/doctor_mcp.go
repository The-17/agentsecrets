package commands

import (
	"os"
	"strings"

	"github.com/The-17/agentsecrets/pkg/keychainauth"
)

// mcpConfigMentionsAgentSecrets reads a real client config and reports whether
// it contains an AgentSecrets entry. All supported shapes include the literal
// server name, so this avoids duplicating five parsers in doctor.
func mcpConfigMentionsAgentSecrets(path string) bool {
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "agentsecrets")
}

// appendMCPCheck closes the onboarding loop: a user can be logged in with a
// project and still have no agent able to call AgentSecrets.
func appendMCPCheck(report *keychainauth.Report) {
	configured := []string{}
	for _, client := range mcpClients() {
		path := client.path()
		if path != "" && mcpConfigMentionsAgentSecrets(path) {
			configured = append(configured, client.name)
		}
	}
	if len(configured) > 0 {
		report.Findings = append(report.Findings, keychainauth.Finding{
			ID:     "mcp",
			Title:  "An AI client is configured for AgentSecrets",
			Status: keychainauth.StatusOK,
			Detail: "Configured clients: " + strings.Join(configured, ", "),
		})
		return
	}
	report.Findings = append(report.Findings, keychainauth.Finding{
		ID:     "mcp",
		Title:  "No AI client is configured for AgentSecrets",
		Status: keychainauth.StatusWarn,
		Detail: "Your agents cannot reach AgentSecrets yet.",
		Remedy: "Run 'agentsecrets mcp install' to configure a detected client.",
	})
}
