package commands

import (
	"testing"

	"github.com/The-17/agentsecrets/pkg/config"
	"github.com/The-17/agentsecrets/pkg/gateway"
)

func TestDeployAgentName(t *testing.T) {
	if got := deployAgentName("my-app", "Production"); got != "my-app-production" {
		t.Fatalf("deployAgentName = %q, want my-app-production", got)
	}
}

func TestDeployProjectConfigIsNonSecret(t *testing.T) {
	base := &config.ProjectConfig{
		ProjectID:   "proj-1",
		ProjectName: "my-app",
		Environment: "development",
		Mode:        "local",
	}
	out := deployProjectConfig(base, "production")

	if out.Mode != string(gateway.ModeCloud) {
		t.Fatalf("mode = %q, want cloud", out.Mode)
	}
	if out.Environment != "production" {
		t.Fatalf("environment = %q, want production", out.Environment)
	}
	if base.Mode != "local" || base.Environment != "development" {
		t.Fatal("deployProjectConfig mutated its input")
	}
}

func TestDeployInitIsRegistered(t *testing.T) {
	var found bool
	for _, cmd := range deployCmd.Commands() {
		if cmd.Name() == "init" {
			found = true
			if cmd.RunE == nil {
				t.Fatal("deploy init has no runner")
			}
		}
	}
	if !found {
		t.Fatal("deploy init is not registered")
	}
}
