// Package auth — OAuth sign-in with Google and GitHub.
//
// The flow is Authorization Code with a loopback redirect:
//
//  1. Ask the server for the provider authorize URL and a signed state.
//  2. Open the browser; the provider redirects back to 127.0.0.1:53682.
//  3. Exchange the code through the server, which holds the client secret.
//  4. Store the session.
//
// A social login proves identity, not possession of the vault key, so it does
// not unlock secrets on this device. The command says so instead of pretending
// otherwise. Existing password accounts keep their password method; the server
// links the social identity rather than replacing it.
package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"time"

	"github.com/The-17/agentsecrets/pkg/config"
)

var (
	oauthLoopbackAddr = "127.0.0.1:53682"
	oauthRedirectURI  = "http://127.0.0.1:53682/callback"
)

const (
	oauthFlowTimeout  = 5 * time.Minute
	oauthCallbackPath = "/callback"
)

const oauthLogomarkDataURI = "data:image/png;base64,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"

func oauthCallbackPage(title, body, badge, icon, tone string) string {
	return fmt.Sprintf(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>%s — AgentSecrets</title>
<style>
*{box-sizing:border-box;margin:0}
body{min-height:100vh;background:#fff;color:#1B1B1B;font-family:helveticaNow,"Helvetica Neue",-apple-system,BlinkMacSystemFont,Arial,sans-serif;-webkit-font-smoothing:antialiased;display:flex;align-items:center;justify-content:center;padding:24px}
main{width:100%%;max-width:400px}
img{width:38px;height:38px;object-fit:contain;display:block;margin-bottom:36px}
.pill{display:inline-flex;align-items:center;padding:4px 12px;border-radius:999px;background:rgba(0,94,80,.10);color:#005E50;font-size:10px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;margin-bottom:12px}
h1{font-size:26px;font-weight:600;letter-spacing:-.02em;line-height:1.2;margin-bottom:8px}
p{font-size:14px;line-height:1.6;color:#52525B;margin-bottom:28px}
.status{display:flex;align-items:center;gap:10px;height:48px;padding:0 18px;border-radius:999px;background:#F3F4F6;color:#3F3F46;font-size:14px;font-weight:500}
.status svg{flex:none;width:18px;height:18px;color:%s}
.foot{margin-top:24px;font-size:12px;color:#A1A1AA}
</style></head><body><main>
<img src="%s" alt="AgentSecrets" width="38" height="38">
<span class="pill">Agent authorization</span>
<h1>%s</h1>
<p>%s</p>
<div class="status"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg><span>%s</span></div>
<p class="foot">Secured by AgentSecrets · zero-knowledge credential infrastructure</p>
</main></body></html>`,
		html.EscapeString(title), tone, oauthLogomarkDataURI,
		html.EscapeString(title), html.EscapeString(body), icon, html.EscapeString(badge))
}

type oauthAuthorizeResponse struct {
	Data struct {
		AuthorizeURL string `json:"authorize_url"`
		State        string `json:"state"`
	} `json:"data"`
}

// OAuthLogin runs the browser loopback flow for provider ("google" or
// "github") and stores the resulting session.
func (s *Service) OAuthLogin(provider string) (*LoginResult, error) {
	if provider != "google" && provider != "github" {
		return nil, fmt.Errorf("unsupported sign-in provider %q", provider)
	}

	// 1. Ask the server for the authorize URL and signed state.
	resp, err := s.API.Call(
		"auth.oauth_authorize",
		"GET",
		nil,
		map[string]string{"provider": provider},
		map[string]string{"redirect_uri": oauthRedirectURI},
	)
	if err != nil {
		return nil, fmt.Errorf("oauth: authorize request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, s.API.DecodeError(resp)
	}
	var authResp oauthAuthorizeResponse
	if err := json.NewDecoder(resp.Body).Decode(&authResp); err != nil {
		return nil, fmt.Errorf("oauth: failed to parse authorize response: %w", err)
	}
	if authResp.Data.AuthorizeURL == "" || authResp.Data.State == "" {
		return nil, fmt.Errorf("oauth: server did not return an authorize URL (is %s enabled?)", provider)
	}

	// 2. Listen on the loopback callback before opening the browser.
	ln, err := net.Listen("tcp", oauthLoopbackAddr)
	if err != nil {
		return nil, fmt.Errorf("oauth: cannot listen on %s: %w", oauthLoopbackAddr, err)
	}

	type callback struct {
		code string
		err  error
	}
	resultCh := make(chan callback, 1)

	mux := http.NewServeMux()
	mux.HandleFunc(oauthCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if e := q.Get("error"); e != "" {
			msg := q.Get("error_description")
			if msg == "" {
				msg = e
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, oauthCallbackPage("Authorization failed", "Sign-in failed: "+msg, "Failed",
				`<path d="M18 6 6 18M6 6l12 12"/>`, "#BE123C"))
			select {
			case resultCh <- callback{err: fmt.Errorf("provider rejected sign-in: %s", msg)}:
			default:
			}
			return
		}
		if q.Get("state") != authResp.Data.State {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, oauthCallbackPage("Authorization failed", "Sign-in state mismatch. Return to your terminal and try again.", "Failed",
				`<path d="M18 6 6 18M6 6l12 12"/>`, "#BE123C"))
			select {
			case resultCh <- callback{err: fmt.Errorf("oauth: state mismatch on callback")}:
			default:
			}
			return
		}
		code := q.Get("code")
		if code == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, oauthCallbackPage("Authorization failed", "Sign-in did not return a code. Return to your terminal and try again.", "Failed",
				`<path d="M18 6 6 18M6 6l12 12"/>`, "#BE123C"))
			select {
			case resultCh <- callback{err: fmt.Errorf("oauth: callback had no code")}:
			default:
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, oauthCallbackPage("Signed in to AgentSecrets",
			"You can close this tab and return to your terminal.", "Connected",
			`<path d="M20 6 9 17l-5-5"/>`, "#007F6A"))
		select {
		case resultCh <- callback{code: code}:
		default:
		}
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if err := openBrowser(authResp.Data.AuthorizeURL); err != nil {
		return nil, fmt.Errorf("oauth: could not open a browser: %w", err)
	}
	// 3. Wait for the provider to redirect back.
	var cb callback
	select {
	case cb = <-resultCh:
	case <-time.After(oauthFlowTimeout):
		return nil, fmt.Errorf("oauth: timed out waiting for the browser (5 minutes)")
	}
	if cb.err != nil {
		return nil, cb.err
	}

	// 4. Exchange the code through the server.
	exResp, err := s.API.Call(
		"auth.oauth_exchange",
		"POST",
		map[string]string{
			"code":         cb.code,
			"redirect_uri": oauthRedirectURI,
			"state":        authResp.Data.State,
		},
		map[string]string{"provider": provider},
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("oauth: exchange failed: %w", err)
	}
	defer exResp.Body.Close()
	if exResp.StatusCode != http.StatusOK {
		return nil, s.API.DecodeError(exResp)
	}
	var login loginResponse
	if err := json.NewDecoder(exResp.Body).Decode(&login); err != nil {
		return nil, fmt.Errorf("oauth: failed to parse exchange response: %w", err)
	}

	// 5. Store the session. A social login carries no keypair or vault material.
	email := login.Data.User.Email
	if email != "" {
		if err := config.SetEmail(email); err != nil {
			return nil, fmt.Errorf("oauth: failed to save email: %w", err)
		}
	}
	if login.Data.User.ID != "" {
		if err := config.SetUserID(login.Data.User.ID); err != nil {
			return nil, fmt.Errorf("oauth: failed to save account id: %w", err)
		}
	}
	if err := config.StoreTokens(
		coalesce(login.AccessToken, login.Data.Access),
		coalesce(login.RefreshToken, login.Data.Refresh),
		coalesce(login.ExpiresAt, login.Data.ExpiresAt),
	); err != nil {
		return nil, fmt.Errorf("oauth: failed to save tokens: %w", err)
	}

	result := &LoginResult{HasKeys: login.Data.User.PublicKey != ""}
	if login.Data.User.PublicKey == "" {
		result.Warnings = append(result.Warnings,
			"Signed in with "+provider+". This device has no vault key yet, so secrets stay locked until you set a vault password.")
	}
	return result, nil
}

// openBrowser opens url in the platform default browser. It is a variable so
// tests can substitute a fake browser.
var openBrowser = func(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}
