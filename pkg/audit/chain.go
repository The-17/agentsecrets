package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
)

// Forensic chain hash versions. Version 1 covered only ordering metadata;
// version 2 also covers the four payload blocks. Both are kept so existing
// databases continue to verify after an upgrade.
const (
	ChainHashLegacy  = "1"
	ChainHashContent = "2"
)

// LegacyChainHash reproduces the original ordering-only chain hash.
func LegacyChainHash(prevID, id, timestamp string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, prevID)
	_, _ = io.WriteString(h, id)
	_, _ = io.WriteString(h, timestamp)
	return hex.EncodeToString(h.Sum(nil))
}

// ContentChainHash covers the event, snapshot, enforcement and resolution
// payloads in addition to the ordering metadata. Payloads are hashed as the
// exact bytes stored in the database, so verification does not depend on
// re-marshalling structs that may have changed shape across releases.
func ContentChainHash(prevID, id, timestamp string, payloads ...[]byte) string {
	h := sha256.New()
	_, _ = io.WriteString(h, prevID)
	_, _ = io.WriteString(h, id)
	_, _ = io.WriteString(h, timestamp)
	for _, payload := range payloads {
		_, _ = h.Write(payload)
	}
	return hex.EncodeToString(h.Sum(nil))
}
