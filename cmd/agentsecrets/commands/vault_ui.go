package commands

import (
	"fmt"

	"github.com/charmbracelet/huh"

	"github.com/The-17/agentsecrets/pkg/auth"
	"github.com/The-17/agentsecrets/pkg/ui"
)

// showRecoveryKey prints a one-time key and asks the user to confirm they saved
// it. It returns true only when the user explicitly confirms.
func showRecoveryKey(key string) bool {
	fmt.Println()
	ui.Warning("Save this recovery key. It is shown once and is never stored on this device.")
	fmt.Println()
	fmt.Printf("  %s\n", key)
	fmt.Println()

	var saved bool
	if err := huh.NewConfirm().
		Title("I have saved the recovery key").
		Description("Without the key and your password, this account cannot be recovered.").
		Value(&saved).
		Run(); err != nil {
		return false
	}
	return saved
}

// showVaultResult prints non-fatal vault warnings and, when a new vault was
// created, shows the one-time recovery key and offers to confirm it.
func showVaultResult(result *auth.LoginResult, password string) {
	if result == nil {
		return
	}
	for _, warning := range result.Warnings {
		ui.Warning(warning)
	}
	if result.RecoveryKey == "" {
		return
	}
	if !showRecoveryKey(result.RecoveryKey) {
		ui.Warning("Recovery not confirmed. Rotate a new key later with 'agentsecrets vault recovery rotate'.")
		return
	}

	var err error
	if v, vk := result.PendingRecovery(); v != nil && len(vk) > 0 {
		// The vault was created in this session, so its key is already derived.
		// Reusing it avoids a second vault fetch and a second Argon2id run.
		err = app.Auth().ConfirmRecoveryPrepared(v, vk, result.VaultVersion)
		if err != nil {
			err = app.Auth().ConfirmRecovery(password)
		}
	} else {
		err = app.Auth().ConfirmRecovery(password)
	}
	result.ClearPendingRecovery()
	if err != nil {
		ui.Warning(fmt.Sprintf("Could not confirm recovery: %v", err))
		return
	}
	ui.Success("Recovery key confirmed.")
}
