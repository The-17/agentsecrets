package commands

import (
	"os"
	"strings"
)

const (
	agentSecretsBegin = "<!-- BEGIN AGENTSECRETS -->"
	agentSecretsEnd   = "<!-- END AGENTSECRETS -->"
	agentSecretsBlock = agentSecretsBegin + `
AgentSecrets is configured for this project. Read .agent/workflows/agentsecrets.md before using credentials, and follow that workflow instead of guessing commands. Secret values never enter agent context.
` + agentSecretsEnd
)

// mergeInstructionBlock inserts the AgentSecrets pointer once and preserves
// every other line of an existing agent instruction file.
func mergeInstructionBlock(existing, block string) string {
	if strings.Contains(existing, agentSecretsBegin) && strings.Contains(existing, agentSecretsEnd) {
		start := strings.Index(existing, agentSecretsBegin)
		end := strings.Index(existing, agentSecretsEnd) + len(agentSecretsEnd)
		return strings.TrimSpace(existing[:start]+block+existing[end:]) + "\n"
	}
	if strings.TrimSpace(existing) == "" {
		return block + "\n"
	}
	return strings.TrimRight(existing, "\n") + "\n\n" + block + "\n"
}

// writeAgentInstructionPointers makes the "your agent already knows" promise
// true for clients that read AGENTS.md or CLAUDE.md, in addition to the
// .agent/workflows file.
func writeAgentInstructionPointers() error {
	for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
		existing := ""
		if data, err := os.ReadFile(name); err == nil {
			existing = string(data)
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := os.WriteFile(name, []byte(mergeInstructionBlock(existing, agentSecretsBlock)), 0644); err != nil {
			return err
		}
	}
	return nil
}
