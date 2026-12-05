package commands

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/The-17/agentsecrets/pkg/config"
	"github.com/The-17/agentsecrets/pkg/gateway"
	"github.com/The-17/agentsecrets/pkg/proxy"
	"github.com/The-17/agentsecrets/pkg/ui"
)

const (
	demoProject  = "agentsecrets-demo"
	demoHost     = "httpbin.org"
	demoURL      = "https://httpbin.org/bearer"
	demoSecret   = "DEMO_KEY"
)

var demoCleanup bool

var demoCmd = &cobra.Command{
	Use:   "demo",
	Short: "Prove credential injection with a synthetic secret",
	Long: `Run one full credential-injected call with no third-party account.

The demo creates a sandbox project, stores a synthetic secret, authorizes the
built-in echo host, makes one call, and prints the response. No secret value is
shown. The sandbox is kept so you can inspect it; pass --cleanup to remove it.`,
	Args:              cobra.NoArgs,
	PersistentPreRunE: keychainAuthMiddleware,
	RunE:              runDemo,
}

func init() {
	demoCmd.Flags().BoolVar(&demoCleanup, "cleanup", false, "Remove the sandbox project after the demo")
}

// demoValue creates a synthetic secret in memory. It is never printed or
// written to an argument, a .env file, or a shell history entry.
func demoValue() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func runDemo(cmd *cobra.Command, args []string) error {
	if !config.IsAuthenticated() {
		return fmt.Errorf("run 'agentsecrets login' first; the demo needs an AgentSecrets account but no third-party account")
	}

	workspaceID, err := requireWorkspace()
	if err != nil {
		return err
	}

	value, err := demoValue()
	if err != nil {
		return err
	}

	ui.StatusRow("Sandbox:", demoProject)
	_, err = app.Projects().Create(demoProject, "AgentSecrets first-call demo")
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "already") {
		return fmt.Errorf("create demo project: %w", err)
	}

	if err := app.Secrets().Set(demoSecret, value); err != nil {
		return fmt.Errorf("store synthetic secret: %w", err)
	}

	if err := verifyPasswordLocally(); err != nil {
		return err
	}
	if err := app.Workspaces().AddAllowlist(workspaceID, demoHost); err != nil {
		return fmt.Errorf("authorize demo host: %w", err)
	}

	result, err := gateway.Call(gateway.CallRequest{
		TargetURL: demoURL,
		Method:    "GET",
		Injections: []proxy.Injection{
			{Style: "bearer", SecretKey: demoSecret},
		},
	}, gateway.Selection{Mode: gateway.ModeLocal, Source: "demo"})
	if err != nil {
		return fmt.Errorf("demo call: %w", err)
	}

	fmt.Println()
	ui.Success(fmt.Sprintf("HTTP %d", result.StatusCode))
	fmt.Println(string(result.Body))
	fmt.Println()
	ui.Success(fmt.Sprintf("Resolved %s and injected it into %s. You saw the response, not the value.", demoSecret, demoHost))
	fmt.Println("Audit: demo  OK  GET  " + demoHost + "  " + demoSecret + "  " + fmt.Sprint(result.StatusCode))

	if demoCleanup {
		if err := app.Projects().Delete(demoProject); err != nil {
			return fmt.Errorf("cleanup demo project: %w", err)
		}
		ui.Info("Sandbox removed.")
	} else {
		ui.Info("Next: agentsecrets project create my-app && agentsecrets secrets set STRIPE_KEY")
	}
	return nil
}
