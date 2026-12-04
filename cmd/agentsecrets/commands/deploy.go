package commands

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/The-17/agentsecrets/pkg/agents"
	"github.com/The-17/agentsecrets/pkg/api"
	"github.com/The-17/agentsecrets/pkg/capabilities"
	"github.com/The-17/agentsecrets/pkg/config"
	"github.com/The-17/agentsecrets/pkg/gateway"
	"github.com/The-17/agentsecrets/pkg/keyring"
	"github.com/The-17/agentsecrets/pkg/pop"
	"github.com/The-17/agentsecrets/pkg/ui"
)

var deployCmd = &cobra.Command{
	Use:   "deploy",
	Short: "Prepare a project for production deployment",
	Long: `Prepare this project for cloud deployment.

	'deploy init' creates or reuses the project's deploy agent, mints a
	production workload token, writes non-secret cloud mode settings, and
	validates the token against the resolver. The token and proof seed are
	shown once. Put them in your platform secret manager as
	AGENTSECRETS_TOKEN and AGENTSECRETS_POP_SEED. No credential file is written.`,
}

var deployInitCmd = &cobra.Command{
	Use:               "init",
	Short:             "Create a deploy identity and workload token",
	Args:              cobra.NoArgs,
	PersistentPreRunE: keychainAuthMiddleware,
	RunE:              runDeployInit,
}

var (
	deployProject string
	deployEnv     string
	deployAgent   string
	deployScope   string
	deployExpires string
	deployAllow   []string
)

func init() {
	deployInitCmd.Flags().StringVarP(&deployProject, "project", "p", "", "Project name or ID. Defaults to the current project binding")
	deployInitCmd.Flags().StringVar(&deployEnv, "env", "production", "Token environment")
	deployInitCmd.Flags().StringVar(&deployAgent, "agent", "", "Existing agent to reuse. Without this, <project>-production is reused or created")
	deployInitCmd.Flags().StringVar(&deployScope, "scope", "project", "project or workspace. Workspace scope requires --agent")
	deployInitCmd.Flags().StringVar(&deployExpires, "expires", "", "Token lifetime, for example 90d. Empty means no expiry")
	deployInitCmd.Flags().StringSliceVar(&deployAllow, "allow", []string{capabilities.ScopeEnvRead, capabilities.ScopeProxyResolve}, "Capability scopes to grant when creating an agent")
	deployCmd.AddCommand(deployInitCmd)
}

// deployAgentName is the default identity for a project's production token.
// Reusing a deterministic name makes a second run mint a token, not an agent.
func deployAgentName(project, environment string) string {
	return project + "-" + strings.ToLower(strings.TrimSpace(environment))
}

// deployProjectConfig returns the non-secret settings written for deployment.
// The SDK reads this same project.json, so CLI and SDK share one mode source.
func deployProjectConfig(project *config.ProjectConfig, environment string) *config.ProjectConfig {
	out := *project
	out.Mode = string(gateway.ModeCloud)
	out.Environment = environment
	return &out
}

func runDeployInit(cmd *cobra.Command, args []string) error {
	environment, err := config.ParseEnvironment(deployEnv)
	if err != nil {
		return fmt.Errorf("--env: %w", err)
	}
	scope := strings.ToLower(strings.TrimSpace(deployScope))
	if scope != "project" && scope != "workspace" {
		return fmt.Errorf("--scope must be project or workspace")
	}
	if scope == "workspace" && deployAgent == "" {
		return fmt.Errorf("--scope workspace requires --agent <name>")
	}

	current, err := config.LoadProjectConfig()
	if err != nil || current == nil || current.ProjectID == "" {
		return fmt.Errorf("run 'agentsecrets init' in the project directory first")
	}
	workspaceID, err := requireWorkspace()
	if err != nil {
		return err
	}
	projectName := current.ProjectName
	if deployProject != "" {
		projectName = deployProject
	}
	if projectName == "" {
		projectName = current.ProjectID
	}

	agentName := deployAgent
	if agentName == "" {
		if scope != "project" {
			return fmt.Errorf("--agent is required when the project has no name")
		}
		agentName = deployAgentName(projectName, environment)
	}

	agent, existing, err := findOrCreateDeployAgent(workspaceID, current.ProjectID, agentName, scope, environment)
	if err != nil {
		return err
	}

	if err := verifyPasswordLocally(); err != nil {
		return err
	}
	token, tokenID, seed, err := issueDeployToken(workspaceID, agent, environment)
	if err != nil {
		return err
	}

	// Persist only non-secret config. Token and seed stay in stdout and the
	// operator's secret manager, never in the project directory.
	if err := config.SaveProjectConfig(deployProjectConfig(current, environment)); err != nil {
		return fmt.Errorf("could not save cloud mode settings: %w", err)
	}

	if err := validateDeployToken(cmd.Context(), token, seed); err != nil {
		return err
	}

	fmt.Println()
	ui.Success("Deployment identity ready")
	ui.StatusRow("Agent:", agent.Name)
	ui.StatusRow("Mode:", string(gateway.ModeCloud))
	ui.StatusRow("Environment:", environment)
	ui.StatusRow("Agent created:", fmt.Sprintf("%t", !existing))
	ui.StatusRow("Token ID:", tokenID)
	ui.StatusRow("Validated:", "resolver accepted the workload identity")
	fmt.Println()
	ui.Warning("Put these values in your platform secret manager. They are shown once.")
	fmt.Printf("  %s=<token>\n", gateway.WorkloadTokenEnv)
	fmt.Printf("  %s=<base64 seed>\n", pop.SeedEnv)
	fmt.Println()
	fmt.Println("  token: " + token)
	fmt.Println("  seed:  " + base64.StdEncoding.EncodeToString(seed))
	fmt.Println()
	ui.Info("Use resolver-mediated call or SDK verbs for production. Use 'agentsecrets env --cloud' only for apps that require environment variables.")
	return nil
}

func findOrCreateDeployAgent(workspaceID, projectID, agentName, scope, environment string) (*agents.Agent, bool, error) {
	agent, err := app.Agents().GetByName(workspaceID, agentName)
	if err == nil {
		if scope == "project" && (agent.ProjectID == nil || *agent.ProjectID != projectID) {
			return nil, false, fmt.Errorf("agent %q is bound to another project; choose another --agent", agentName)
		}
		return agent, true, nil
	}

	if scope == "workspace" {
		return nil, false, fmt.Errorf("agent %q was not found; create it in the dashboard or with 'agentsecrets agent create' first", agentName)
	}

	signer, err := pop.NewProofSigner()
	if err != nil {
		return nil, false, err
	}
	caps, err := capabilities.ParseScopes(deployAllow)
	if err != nil {
		return nil, false, err
	}
	if caps == nil {
		caps = &capabilities.AgentCapabilities{}
	}
	caps.ConfirmationKey = signer.PublicKey()

	expires, err := agents.ParseExpiresInDays(deployExpires)
	if err != nil {
		return nil, false, err
	}
	resp, err := app.Agents().Register(agents.RegisterRequest{
		Name:          agentName,
		WorkspaceID:   workspaceID,
		ProjectID:     projectID,
		Environment:   environment,
		Label:         "deploy",
		ExpiresInDays: expires,
		Capabilities:  caps,
	})
	if err != nil {
		return nil, false, fmt.Errorf("agent creation failed: %w", err)
	}
	if err := keyring.SetAgentProofSeed(resp.Token, signer.Seed()); err != nil {
		return nil, false, fmt.Errorf("token was minted PoP-bound but its key could not be saved: %w", err)
	}
	if err := keyring.SetAgentProofSeedByName(resp.Agent.Name, signer.Seed()); err != nil {
		return nil, false, fmt.Errorf("agent proof seed could not be saved: %w", err)
	}
	return &resp.Agent, false, nil
}

func issueDeployToken(workspaceID string, agent *agents.Agent, environment string) (string, string, []byte, error) {
	seed, ok := keyring.GetAgentProofSeedByName(agent.Name)
	if !ok {
		return "", "", nil, fmt.Errorf("no proof seed for agent %q; recreate it with 'agentsecrets agent create'", agent.Name)
	}
	expires, err := agents.ParseExpiresInDays(deployExpires)
	if err != nil {
		return "", "", nil, err
	}
	resp, err := app.Agents().TokenIssue(workspaceID, agent.ID, agents.IssueTokenRequest{
		Environment:   environment,
		Label:         "deploy",
		ExpiresInDays: expires,
	})
	if err != nil {
		return "", "", nil, fmt.Errorf("token issue failed: %w", err)
	}
	if err := keyring.SetAgentProofSeed(resp.Token, seed); err != nil {
		return "", "", nil, fmt.Errorf("token was minted PoP-bound but its key could not be saved: %w", err)
	}
	return resp.Token, resp.TokenID, seed, nil
}

func validateDeployToken(ctx context.Context, token string, seed []byte) error {
	signer, err := pop.NewProofSignerFromSeed(seed)
	if err != nil {
		return err
	}
	pop.SetProofSigner(signer)
	defer pop.SetProofSigner(nil)

	identity, err := api.FetchWorkloadIdentity(ctx, gateway.ResolverURL(), token)
	if err != nil {
		return fmt.Errorf("resolver rejected the new token: %w", err)
	}
	if identity == nil {
		return fmt.Errorf("resolver returned no identity for the new token")
	}
	return nil
}
