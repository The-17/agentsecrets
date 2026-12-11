package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/The-17/agentsecrets/pkg/config"
	"github.com/The-17/agentsecrets/pkg/crypto"
	"github.com/The-17/agentsecrets/pkg/vault"
)

// LoginResult reports what happened to the vault during login or signup.
// RecoveryKey is non-empty only when a new vault was created and the key has
// not been shown before. It must be displayed once and never persisted.
type LoginResult struct {
	RecoveryKey  string
	VaultVersion int
	VaultCreated bool
	Warnings     []string
	// HasKeys reports whether the account already has an encryption keypair.
	// A social sign-up creates an account with no keys, so the CLI must run
	// first-time key setup instead of asking for an existing password.
	HasKeys bool
	// RecoveryConfirmed reports whether the vault's recovery key has been
	// confirmed saved. Enrollment in OPAQUE is gated on this: enrolling an
	// account whose recovery key was never saved can strand it, because the
	// password factor is removed by enrollment.
	RecoveryConfirmed bool
	// OpaqueAuthenticated reports that this session authenticated through the
	// OPAQUE exchange (the login/finish response carried a session key). It is
	// the authoritative "do not enroll again" signal; enrollment must not run
	// when the session already used OPAQUE, or it would rotate the record on
	// every login.
	OpaqueAuthenticated bool

	// pendingVault and pendingVK are in-memory only and are never serialized.
	// They are set when this session just created the vault, so recovery
	// confirmation can reuse the derived key instead of running Argon2id again.
	pendingVault *vault.Vault
	pendingVK    []byte
}

// PendingRecovery returns the vault and key from a vault created in this
// session. It returns nil when the vault was loaded from the server instead.
// The key is secret material and must never be logged or persisted.
func (r *LoginResult) PendingRecovery() (*vault.Vault, []byte) {
	if r == nil {
		return nil, nil
	}
	return r.pendingVault, r.pendingVK
}

// ClearPendingRecovery drops the in-memory key once confirmation has run.
func (r *LoginResult) ClearPendingRecovery() {
	if r == nil {
		return
	}
	r.pendingVault = nil
	for i := range r.pendingVK {
		r.pendingVK[i] = 0
	}
	r.pendingVK = nil
}

type vaultEnvelope struct {
	Vault        json.RawMessage `json:"vault"`
	VaultVersion int             `json:"vault_version"`
}

// decodeVault parses, structurally validates, and verifies a server vault.
// It also enforces the per-device proof-key pin.
func decodeVault(raw json.RawMessage, userID string) (*vault.Vault, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var v vault.Vault
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("vault: parse: %w", err)
	}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	if err := v.Verify(userID); err != nil {
		return nil, err
	}
	if err := v.PinPublicKey(config.GetVaultPubKey()); err != nil {
		return nil, err
	}
	return &v, nil
}

// loginVault parses the vault returned by the login response. It returns a nil
// record when the server has not stored one yet.
func (s *Service) loginVault(data loginData, userID string) (*vault.Vault, int, error) {
	if len(data.Vault) == 0 || string(data.Vault) == "null" {
		return nil, 0, nil
	}
	if userID == "" {
		return nil, 0, fmt.Errorf("login: server returned a vault without an account id")
	}
	v, err := decodeVault(data.Vault, userID)
	if err != nil {
		return nil, 0, fmt.Errorf("login: %w", err)
	}
	version := data.VaultVersion
	if v != nil && version == 0 {
		version = v.VaultVersion
	}
	return v, version, nil
}

// fetchVault reads the vault record. supported is false when the server has no
// vault endpoint yet, which lets old servers keep working during rollout.
func (s *Service) fetchVault(userID string) (v *vault.Vault, version int, supported bool, err error) {
	resp, err := s.API.Call("auth.vault", "GET", nil, nil, nil)
	if err != nil {
		return nil, 0, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return nil, 0, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, true, s.API.DecodeError(resp)
	}

	var env struct {
		Data vaultEnvelope `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, 0, true, fmt.Errorf("vault: parse response: %w", err)
	}
	v, err = decodeVault(env.Data.Vault, userID)
	if err != nil {
		return nil, 0, true, err
	}
	version = env.Data.VaultVersion
	if v != nil && version == 0 {
		version = v.VaultVersion
	}
	return v, version, true, nil
}

func (s *Service) putVault(v *vault.Vault, expectedVersion int) error {
	return s.API.CallNoContent("auth.vault", "PUT", map[string]interface{}{
		"expected_version": expectedVersion,
		"vault":            v,
	}, nil, nil, http.StatusOK)
}

func (s *Service) pinVault(v *vault.Vault) error {
	if v == nil || v.VaultPubKey == "" {
		return nil
	}
	if config.GetVaultPubKey() == v.VaultPubKey {
		return nil
	}
	return config.SetVaultPubKey(v.VaultPubKey)
}

// unlockLoginKey prefers the vault, then the legacy blob, and finally tries the
// bridge so a password change made by an old client is healed. bridgeVK is set
// only when the legacy key opened the bridge and the password envelope is stale.
// vaultVK is set when the vault's password envelope opened it, and is what the
// split-share migration needs to re-wrap the vault without a second Argon2id.
func (s *Service) unlockLoginKey(userID, password string, record *vault.Vault, encPrivKey, salt string, exportKey []byte) (privateKey []byte, fromVault bool, bridgeVK, vaultVK []byte, err error) {
	if record != nil {
		// A v2 vault requires both the password share and the OPAQUE share.
		// Without an export key (a plain password login) it cannot be opened,
		// and the caller must use the OPAQUE login instead.
		if record.IsSplit() {
			if len(exportKey) == 0 {
				return nil, false, nil, nil, fmt.Errorf("login: this vault requires the OPAQUE login exchange")
			}
			vk, uerr := record.UnlockWithShares(userID, password, exportKey)
			if uerr != nil {
				return nil, false, nil, nil, fmt.Errorf("login: vault: %w", uerr)
			}
			pk, perr := record.PrivateKey(userID, vk)
			if perr != nil {
				return nil, false, nil, nil, fmt.Errorf("login: vault: %w", perr)
			}
			return pk, true, nil, vk, nil
		}
		hasPassword, hasPasskey := false, false
		for _, envelopeType := range record.EnvelopeTypes() {
			switch envelopeType {
			case vault.TypePassword:
				hasPassword = true
			case vault.TypePasskey:
				hasPasskey = true
			}
		}
		if !hasPassword && hasPasskey {
			return nil, false, nil, nil, fmt.Errorf("login: this account requires a passkey, which this CLI version does not support yet")
		}
		if vk, uerr := record.UnlockWithPassword(userID, password); uerr == nil {
			pk, perr := record.PrivateKey(userID, vk)
			if perr != nil {
				return nil, false, nil, nil, fmt.Errorf("login: vault: %w", perr)
			}
			return pk, true, nil, vk, nil
		}
	}

	if encPrivKey == "" || salt == "" {
		if record != nil {
			return nil, false, nil, nil, fmt.Errorf("login: vault password envelope failed and legacy key material is missing")
		}
		return nil, false, nil, nil, fmt.Errorf("login: encryption keys missing from server response")
	}

	privateKey, err = crypto.DecryptPrivateKey(encPrivKey, password, salt)
	if err != nil {
		return nil, false, nil, nil, fmt.Errorf("login: %w", err)
	}
	if record != nil {
		if vk, berr := record.UnlockWithBridge(userID, privateKey); berr == nil {
			return privateKey, false, vk, nil, nil
		}
	}
	return privateKey, false, nil, nil, nil
}

type vaultLoginState struct {
	UserID        string
	Password      string
	PrivateKey    []byte
	Record        *vault.Vault
	Version       int
	FromVault     bool
	BridgeVK      []byte
	VK            []byte
	ExportKey     []byte
	ServerVaultV2 bool
	Result        *LoginResult
}

// ensureVault creates a vault for a migrated account, heals a stale password
// envelope through the bridge, or records the existing vault version. Failures
// are warnings because the legacy key path still lets the user work.
func (s *Service) ensureVault(state *vaultLoginState) error {
	if state.UserID == "" {
		state.Result.Warnings = append(state.Result.Warnings, "server did not return an account id; vault setup skipped")
		return nil
	}
	if state.Record != nil {
		if state.FromVault {
			state.Result.VaultVersion = state.Version
			state.Result.RecoveryConfirmed = state.Record.RecoveryConfirmed
			if err := s.maybeMigrateToShares(state); err != nil {
				state.Result.Warnings = append(state.Result.Warnings, fmt.Sprintf("vault share migration failed: %v", err))
			}
			return s.pinVault(state.Record)
		}
		if state.BridgeVK != nil {
			// Work on a copy: a failed upload must not leave the in-memory
			// record ahead of the version the server actually holds.
			repaired := state.Record.Clone()
			repaired.BumpVersion()
			if err := repaired.Sign(state.UserID, state.BridgeVK); err != nil {
				state.Result.Warnings = append(state.Result.Warnings, fmt.Sprintf("vault repair sign failed: %v", err))
				return nil
			}
			if err := s.putVault(repaired, state.Version); err != nil {
				state.Result.Warnings = append(state.Result.Warnings, fmt.Sprintf("vault repair upload failed: %v", err))
				return nil
			}
			state.Record = repaired
			state.Version = repaired.VaultVersion
			state.Result.VaultVersion = state.Record.VaultVersion
			state.Result.RecoveryConfirmed = state.Record.RecoveryConfirmed
			return s.pinVault(state.Record)
		}
		state.Result.Warnings = append(state.Result.Warnings, "vault exists but no envelope matched this login; the legacy key was used")
		return nil
	}

	existing, version, supported, err := s.fetchVault(state.UserID)
	if err != nil {
		state.Result.Warnings = append(state.Result.Warnings, fmt.Sprintf("vault check failed: %v", err))
		return nil
	}
	if !supported {
		state.Result.Warnings = append(state.Result.Warnings, "server does not support vault storage yet; the account remains on the legacy key")
		return nil
	}
	if existing != nil {
		if vk, uerr := existing.UnlockWithPassword(state.UserID, state.Password); uerr == nil {
			if pk, perr := existing.PrivateKey(state.UserID, vk); perr == nil && bytes.Equal(pk, state.PrivateKey) {
				state.Result.VaultVersion = version
				state.Result.RecoveryConfirmed = existing.RecoveryConfirmed
				return s.pinVault(existing)
			}
		}
		// Another device changed the password. Heal the stale envelope
		// through the bridge and re-wrap it under this password.
		bridgeVK, berr := existing.UnlockWithBridge(state.UserID, state.PrivateKey)
		if berr != nil {
			return fmt.Errorf("vault repair: the server vault does not match this account key: %w", berr)
		}
		if err := existing.RewrapPassword(state.UserID, bridgeVK, state.Password); err != nil {
			return fmt.Errorf("vault repair: password re-wrap failed: %w", err)
		}
		existing.BumpVersion()
		if err := existing.Sign(state.UserID, bridgeVK); err != nil {
			return fmt.Errorf("vault repair: signing failed: %w", err)
		}
		if err := s.putVault(existing, version); err != nil {
			return fmt.Errorf("vault repair: upload failed: %w", err)
		}
		state.Result.VaultVersion = existing.VaultVersion
		state.Result.RecoveryConfirmed = existing.RecoveryConfirmed
		return s.pinVault(existing)
	}

	v, material, err := vault.Create(state.UserID, state.Password, state.PrivateKey)
	if err != nil {
		state.Result.Warnings = append(state.Result.Warnings, fmt.Sprintf("vault create failed: %v", err))
		return nil
	}
	if err := s.putVault(v, 0); err != nil {
		state.Result.Warnings = append(state.Result.Warnings, fmt.Sprintf("vault upload failed: %v", err))
		return nil
	}
	state.Result.RecoveryKey = vault.EncodeRecoveryKey(material.RecoveryKey)
	state.Result.VaultCreated = true
	state.Result.VaultVersion = v.VaultVersion
	state.Result.pendingVault = v
	state.Result.pendingVK = material.VK
	return s.pinVault(v)
}

// enforceV2Vault upgrades an account's vault to the v2 split-share scheme at
// OPAQUE enrollment, when the encryption key is derivable from the password. It
// is best-effort: a failure leaves the v1 vault working and the next OPAQUE
// login migrates it. The export key from the just-completed registration is the
// second share's KEK, so enrollment immediately closes the data-at-rest gap.
func (s *Service) enforceV2Vault(email, password string, exportKey []byte) error {
	userID := config.GetUserID()
	if userID == "" {
		return nil
	}
	v, version, supported, err := s.fetchVault(userID)
	if err != nil || !supported || v == nil {
		return nil
	}
	if v.IsSplit() {
		// Already v2. A re-enrollment (e.g. after recovery) re-wraps the OPAQUE
		// share, but that needs the full Vault Key, which only recovery holds,
		// so it is done by the caller.
		return nil
	}
	vk, err := v.UnlockWithPassword(userID, password)
	if err != nil {
		return fmt.Errorf("vault unlock for split migration: %w", err)
	}
	if err := v.MigrateToShares(userID, password, vk, exportKey); err != nil {
		return err
	}
	v.MinClientVersion = vault.MinClientVersionV2
	v.BumpVersion()
	if err := v.Sign(userID, vk); err != nil {
		return err
	}
	return s.putVault(v, version)
}

// maybeMigrateToShares upgrades a v1 vault to the v2 split-share scheme when
// every gate allows it: the session authenticated through OPAQUE (export key
// present), the server advertises vault_v2, the recovery key is confirmed, and
// the vault is still v1. This is the only place a vault is upgraded, and it
// runs client-side because the server never holds a key. A failure is a
// warning, never a login blocker: the v1 vault keeps working.
func (s *Service) maybeMigrateToShares(state *vaultLoginState) error {
	if state.Record == nil || state.Record.IsSplit() {
		return nil
	}
	if len(state.ExportKey) == 0 || !state.ServerVaultV2 {
		return nil
	}
	if !state.Result.RecoveryConfirmed {
		return nil
	}
	if len(state.VK) == 0 {
		return nil
	}
	// Mutate a copy so a failed upload leaves the v1 record intact and keeps
	// state.Version equal to the version the server actually holds.
	candidate := state.Record.Clone()
	if err := candidate.MigrateToShares(state.UserID, state.Password, state.VK, state.ExportKey); err != nil {
		return err
	}
	candidate.MinClientVersion = vault.MinClientVersionV2
	candidate.BumpVersion()
	if err := candidate.Sign(state.UserID, state.VK); err != nil {
		return err
	}
	if err := s.putVault(candidate, state.Version); err != nil {
		return err
	}
	state.Record = candidate
	state.Version = candidate.VaultVersion
	state.Result.VaultVersion = state.Record.VaultVersion
	return nil
}

// ConfirmRecovery marks the recovery key as saved after the user proves they
// stored it. The password is used only to unlock the vault in memory.
func (s *Service) ConfirmRecovery(password string) error {
	userID := config.GetUserID()
	if userID == "" {
		return fmt.Errorf("confirm recovery: no account id stored; log in again")
	}
	v, version, supported, err := s.fetchVault(userID)
	if err != nil {
		return err
	}
	if !supported || v == nil {
		return fmt.Errorf("confirm recovery: no vault is available for this account")
	}
	if v.RecoveryConfirmed {
		return nil
	}
	vk, err := v.UnlockWithPassword(userID, password)
	if err != nil {
		return fmt.Errorf("confirm recovery: %w", err)
	}
	v.ConfirmRecovery()
	v.BumpVersion()
	if err := v.Sign(userID, vk); err != nil {
		return fmt.Errorf("confirm recovery: %w", err)
	}
	if err := s.putVault(v, version); err != nil {
		return fmt.Errorf("confirm recovery: %w", err)
	}
	return s.pinVault(v)
}

// ConfirmRecoveryPrepared confirms a vault created earlier in this session.
// It reuses the vault and key already in memory, so it skips the extra vault
// fetch and Argon2id derivation that ConfirmRecovery needs. expectedVersion is
// the server version from the vault creation upload.
func (s *Service) ConfirmRecoveryPrepared(v *vault.Vault, vk []byte, expectedVersion int) error {
	userID := config.GetUserID()
	if userID == "" {
		return fmt.Errorf("confirm recovery: no account id stored; log in again")
	}
	if v == nil || len(vk) == 0 {
		return fmt.Errorf("confirm recovery: prepared vault is unavailable")
	}
	if v.RecoveryConfirmed {
		return nil
	}
	v.ConfirmRecovery()
	v.BumpVersion()
	if err := v.Sign(userID, vk); err != nil {
		return fmt.Errorf("confirm recovery: %w", err)
	}
	if err := s.putVault(v, expectedVersion); err != nil {
		return fmt.Errorf("confirm recovery: %w", err)
	}
	return s.pinVault(v)
}

// VaultStatus is metadata only. It never unlocks the vault.
type VaultStatus struct {
	Supported bool
	Version   int
	Confirmed bool
	Envelopes []string
}

// Status reports the vault envelope types for the status command.
func (s *Service) VaultStatus() (*VaultStatus, error) {
	userID := config.GetUserID()
	if userID == "" {
		return nil, fmt.Errorf("vault status: no account id stored; log in again")
	}
	v, version, supported, err := s.fetchVault(userID)
	if err != nil {
		return nil, err
	}
	if !supported {
		return &VaultStatus{Supported: false}, nil
	}
	if v == nil {
		return &VaultStatus{Supported: true}, nil
	}
	return &VaultStatus{
		Supported: true,
		Version:   version,
		Confirmed: v.RecoveryConfirmed,
		Envelopes: v.EnvelopeTypes(),
	}, nil
}

// RecoveryRotation carries the in-memory state between showing a new recovery
// key and retiring the old one. VK and the vault never leave the process.
type RecoveryRotation struct {
	Key        string
	EnvelopeID string
	UserID     string
	VK         []byte
	Version    int
	Vault      *vault.Vault
}

// BeginRecoveryRotation adds a new recovery envelope and uploads it. The old
// key stays valid until FinishRecoveryRotation is called.
func (s *Service) BeginRecoveryRotation(password string) (*RecoveryRotation, error) {
	userID := config.GetUserID()
	if userID == "" {
		return nil, fmt.Errorf("rotate recovery: no account id stored; log in again")
	}
	v, version, supported, err := s.fetchVault(userID)
	if err != nil {
		return nil, err
	}
	if !supported || v == nil {
		return nil, fmt.Errorf("rotate recovery: no vault is available for this account")
	}
	vk, err := v.UnlockWithPassword(userID, password)
	if err != nil {
		return nil, fmt.Errorf("rotate recovery: %w", err)
	}
	key, id, err := v.RotateRecoveryKey(userID, vk)
	if err != nil {
		return nil, fmt.Errorf("rotate recovery: %w", err)
	}
	v.BumpVersion()
	if err := v.Sign(userID, vk); err != nil {
		return nil, fmt.Errorf("rotate recovery: %w", err)
	}
	if err := s.putVault(v, version); err != nil {
		return nil, fmt.Errorf("rotate recovery: %w", err)
	}
	return &RecoveryRotation{
		Key:        key,
		EnvelopeID: id,
		UserID:     userID,
		VK:         vk,
		Version:    v.VaultVersion,
		Vault:      v,
	}, nil
}

// FinishRecoveryRotation retires every recovery envelope except the new one.
// ResumeRecoveryRotation rebuilds the in-memory rotation state from the local
// marker after an interruption. The Vault Key is re-derived from the password;
// it is never persisted.
func (s *Service) ResumeRecoveryRotation(password string) (*RecoveryRotation, error) {
	envelopeID, version := config.GetPendingRecovery()
	if envelopeID == "" {
		return nil, fmt.Errorf("rotate recovery: no pending rotation to resume")
	}
	userID := config.GetUserID()
	if userID == "" {
		return nil, fmt.Errorf("rotate recovery: no account id stored; log in again")
	}
	v, _, supported, err := s.fetchVault(userID)
	if err != nil {
		return nil, err
	}
	if !supported || v == nil {
		return nil, fmt.Errorf("rotate recovery: no vault is available for this account")
	}
	vk, err := v.UnlockWithPassword(userID, password)
	if err != nil {
		return nil, fmt.Errorf("rotate recovery: %w", err)
	}
	return &RecoveryRotation{
		EnvelopeID: envelopeID,
		UserID:     userID,
		VK:         vk,
		Version:    version,
		Vault:      v,
	}, nil
}

func (s *Service) FinishRecoveryRotation(rot *RecoveryRotation) error {
	if rot == nil || rot.Vault == nil {
		return fmt.Errorf("rotate recovery: missing rotation state")
	}
	if _, err := rot.Vault.RemoveRecoveryEnvelopesExcept(rot.EnvelopeID); err != nil {
		return fmt.Errorf("rotate recovery: %w", err)
	}
	rot.Vault.BumpVersion()
	if err := rot.Vault.Sign(rot.UserID, rot.VK); err != nil {
		return fmt.Errorf("rotate recovery: %w", err)
	}
	if err := s.putVault(rot.Vault, rot.Version); err != nil {
		return fmt.Errorf("rotate recovery: %w", err)
	}
	return nil
}
