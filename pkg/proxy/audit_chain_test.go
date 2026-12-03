package proxy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/The-17/agentsecrets/pkg/audit"
	"github.com/The-17/agentsecrets/pkg/log"
	"github.com/The-17/agentsecrets/pkg/proxy"
)

// TestForensicChainDetectsContentTampering is the F10 regression. The chain
// must break when a payload is edited, not just when a chain_hash is edited.
func TestForensicChainDetectsContentTampering(t *testing.T) {
	tmpDir := t.TempDir()
	logger, err := proxy.NewAuditLogger(filepath.Join(tmpDir, "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	created := time.Now().UTC()
	logger.LogForensic(proxy.ForensicAuditEvent{
		ID:        "log_content_1",
		Version:   "2",
		CreatedAt: created,
		Event: proxy.EventBlock{
			Type:       "proxy_call",
			Domain:     "api.example.com",
			Path:       "/v1/charge",
			Method:     "POST",
			StatusCode: 200,
			Outcome:    "success",
		},
	})
	logger.Flush()

	logSvc, err := log.NewService(nil, logger.DB())
	if err != nil {
		t.Fatal(err)
	}
	if err := logSvc.VerifyChain(); err != nil {
		t.Fatalf("fresh chain must verify: %v", err)
	}

	if _, err := logger.DB().Exec("UPDATE forensic_audit_events SET event_json = ? WHERE id = ?",
		`{"type":"proxy_call","domain":"attacker.example"}`, "log_content_1"); err != nil {
		t.Fatal(err)
	}
	if err := logSvc.VerifyChain(); err == nil {
		t.Fatal("editing a payload must break the chain")
	}
}

// TestForensicChainVerifiesLegacyRows keeps upgrades safe: rows written before
// content hashing existed still verify with the original ordering-only formula.
func TestForensicChainVerifiesLegacyRows(t *testing.T) {
	tmpDir := t.TempDir()
	logger, err := proxy.NewAuditLogger(filepath.Join(tmpDir, "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	id := "log_legacy_1"
	created := time.Now().UTC()
	ts := created.Format(time.RFC3339Nano)
	h := sha256.Sum256([]byte("genesis_block" + id + ts))
	legacyHash := hex.EncodeToString(h[:])

	if _, err := logger.DB().Exec(`INSERT INTO forensic_audit_events
		(id, version, created_at, chain_hash, event_json, snapshot_json, enforcement_json, resolution_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, "2", created, legacyHash, `{}`, `{}`, `{}`, `{}`); err != nil {
		t.Fatal(err)
	}

	logSvc, err := log.NewService(nil, logger.DB())
	if err != nil {
		t.Fatal(err)
	}
	if err := logSvc.VerifyChain(); err != nil {
		t.Fatalf("legacy row must still verify: %v", err)
	}

	// The content hash differs from the legacy one, so a stale row cannot be
	// silently re-labelled as content-hashed.
	if audit.ContentChainHash("genesis_block", id, ts, []byte(`{}`), []byte(`{}`), []byte(`{}`), []byte(`{}`)) == legacyHash {
		t.Fatal("content hash must differ from the legacy hash")
	}
}
