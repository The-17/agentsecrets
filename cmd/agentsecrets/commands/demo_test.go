package commands

import (
	"testing"
)

func TestDemoValueIsSyntheticAndUnprinted(t *testing.T) {
	a, err := demoValue()
	if err != nil {
		t.Fatal(err)
	}
	b, err := demoValue()
	if err != nil {
		t.Fatal(err)
	}
	if a == "" || b == "" || a == b {
		t.Fatal("demo values must be non-empty and random")
	}
	if len(a) < 32 {
		t.Fatalf("demo value too short: %d", len(a))
	}
	if demoCmd.Use != "demo" {
		t.Fatalf("demo command use = %q", demoCmd.Use)
	}
	if flag := demoCmd.Flags().Lookup("cleanup"); flag == nil {
		t.Fatal("demo cleanup flag is missing")
	}
	if flag := demoCmd.Flags().Lookup("value"); flag != nil {
		t.Fatal("demo must not accept a value flag")
	}
}

func TestDemoIsRegistered(t *testing.T) {
	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == "demo" {
			return
		}
	}
	t.Fatal("demo command is not registered")
}
