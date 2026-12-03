package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/The-17/agentsecrets/pkg/api"
	"github.com/The-17/agentsecrets/pkg/capabilities"
	"github.com/The-17/agentsecrets/pkg/keyring"
)

// OfflineMaxAge bounds how long a cached token may be used when the validation
// API is unreachable. Revocation freshness is only as good as the last online
// validation, so an offline session must expire even if the network stays down.
const OfflineMaxAge = 24 * time.Hour

type CachedToken struct {
	TokenID      string
	AgentID      string
	AgentName    string
	WorkspaceID  string
	ProjectID    string
	Environment  string
	Capabilities capabilities.AgentCapabilities
	ExpiresAt    *time.Time
	ValidatedAt  time.Time
	// Offline is true when this record came from the local keyring fallback
	// rather than a successful API validation. Audit records label it as such.
	Offline bool
}

type TokenCache struct {
	mu     sync.RWMutex
	tokens map[string]*CachedToken
	ttl    time.Duration
}

func NewTokenCache(ttl time.Duration) *TokenCache {
	return &TokenCache{
		tokens: make(map[string]*CachedToken),
		ttl:    ttl,
	}
}

// PurgeRevoked removes any cached token whose ID or agent ID appears in the
// given revocation list, forcing a fresh (and failing) revalidation next time.
func (c *TokenCache) PurgeRevoked(revokedIDs []string) {
	if len(revokedIDs) == 0 {
		return
	}
	revoked := make(map[string]bool, len(revokedIDs))
	for _, id := range revokedIDs {
		revoked[id] = true
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	for token, cached := range c.tokens {
		if revoked[cached.TokenID] || revoked[cached.AgentID] {
			delete(c.tokens, token)
		}
	}
}

type verifyResponse struct {
	Valid        bool                           `json:"valid"`
	Reason       string                         `json:"reason,omitempty"`
	AgentID      string                         `json:"agent_id,omitempty"`
	AgentName    string                         `json:"agent_name,omitempty"`
	WorkspaceID  string                         `json:"workspace_id,omitempty"`
	ProjectID    string                         `json:"project_id,omitempty"`
	Environment  string                         `json:"environment,omitempty"`
	Capabilities capabilities.AgentCapabilities `json:"capabilities,omitempty"`
	TokenID      string                         `json:"token_id,omitempty"`
}

func (c *TokenCache) Validate(token string, apiClient *api.Client) (*CachedToken, error) {
	c.mu.RLock()
	cached, exists := c.tokens[token]
	c.mu.RUnlock()

	if exists && time.Since(cached.ValidatedAt) < c.ttl {
		return cached, nil
	}

	if apiClient == nil {
		return nil, fmt.Errorf("API client not available for token validation")
	}

	// Make call to backend internal verify endpoint
	payload := map[string]string{
		"token": token,
	}

	resp, err := apiClient.Call("agents.token_validate", "POST", payload, nil, nil)
	if err != nil || resp.StatusCode >= 500 {
		// Network or server error — try local keyring fallback
		agentName, findErr := keyring.FindAgentNameByToken(token)
		if findErr == nil {
			capsBytes, getErr := keyring.GetAgentCapabilities(agentName)
			validation, valErr := keyring.GetAgentValidation(agentName)
			if getErr == nil && valErr == nil && len(capsBytes) > 0 {
				var caps capabilities.AgentCapabilities
				if unmarshalErr := json.Unmarshal(capsBytes, &caps); unmarshalErr == nil {
					// The fallback may only use what the last successful online
					// validation confirmed. Its timestamp must not be refreshed
					// here, or a long outage would extend the offline window
					// indefinitely and make revocation freshness meaningless.
					age := time.Since(validation.ValidatedAt)
					if age > OfflineMaxAge {
						return nil, fmt.Errorf("offline token validation expired %.0f hours ago; reconnect to the AgentSecrets service", age.Hours())
					}
					cachedToken := &CachedToken{
						TokenID:      "cached_" + agentName,
						AgentID:      agentName,
						AgentName:    agentName,
						WorkspaceID:  validation.WorkspaceID,
						ProjectID:    validation.ProjectID,
						Environment:  validation.Environment,
						Capabilities: caps,
						ValidatedAt:  validation.ValidatedAt,
						Offline:      true,
					}
					c.mu.Lock()
					c.tokens[token] = cachedToken
					c.mu.Unlock()
					return cachedToken, nil
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("failed to call token validation API: %w", err)
		}
		return nil, fmt.Errorf("token validation API returned status %d", resp.StatusCode)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token validation API returned status %d", resp.StatusCode)
	}

	var res verifyResponse
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("failed to decode verification response: %w", err)
	}

	if !res.Valid {
		return nil, fmt.Errorf("invalid token: %s", res.Reason)
	}

	// Cache validated capabilities in the local keyring for offline fallback.
	// The validation record carries the timestamp and scope the server actually
	// confirmed, so a later offline call cannot invent a wider scope.
	if res.AgentName != "" {
		_ = keyring.SetAgentToken(res.AgentName, token)
		capsBytes, marshalErr := json.Marshal(res.Capabilities)
		if marshalErr == nil {
			_ = keyring.SetAgentCapabilities(res.AgentName, capsBytes)
		}
		_ = keyring.SetAgentValidation(res.AgentName, keyring.AgentValidation{
			ValidatedAt: time.Now().UTC(),
			WorkspaceID: res.WorkspaceID,
			ProjectID:   res.ProjectID,
			Environment: res.Environment,
		})
	}

	cachedToken := &CachedToken{
		TokenID:      res.TokenID,
		AgentID:      res.AgentID,
		AgentName:    res.AgentName,
		WorkspaceID:  res.WorkspaceID,
		ProjectID:    res.ProjectID,
		Environment:  res.Environment,
		Capabilities: res.Capabilities,
		ValidatedAt:  time.Now(),
	}

	c.mu.Lock()
	c.tokens[token] = cachedToken
	c.mu.Unlock()

	return cachedToken, nil
}
