/**
 * OAuth 2.1 Authorization Code + PKCE client (RFC 7636 / RFC 8252 loopback).
 *
 * Used by the `auth_login` tool so the bridge can authenticate with NO
 * credential pre-configured: the human opens the returned URL in a
 * browser, approves, and the loopback callback completes the exchange in
 * the background. Tokens land in the 0600 session store — never in MCP
 * client config, never in chat.
 *
 * Server contract (control plane — required endpoints):
 *   GET  {control}/.well-known/oauth-authorization-server   (optional discovery)
 *   GET  {control}/oauth/authorize?response_type=code&client_id=agentsecrets-mcp
 *        &redirect_uri=http://127.0.0.1:{port}/callback&scope=...&state=...&code_challenge=...
 *   POST {control}/oauth/token  {grant_type: authorization_code|refresh_token, ...}
 *
 * If the control plane does not serve these yet, every method throws
 * OAuthNotAvailable with fallback instructions (CLI token-export flow).
 * The bridge never fakes a login.
 */

import * as crypto from 'node:crypto';
import * as http from 'node:http';

const LOGOMARK_DATA_URI =
  'data:image/png;base64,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';

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (ch) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch] as string
  );
}

/** Branded loopback callback page, matching cloud.agentsecrets.tech. */
export function callbackHtml(kind: 'success' | 'cancelled' | 'error', detail?: string): string {
  const copy = kind === 'success'
    ? {
        pill: 'Agent authorization',
        title: 'AgentSecrets connected',
        body: 'Your agent can now use your account. Close this tab and return to your agent.',
        badge: 'Connected',
        icon: '<path d="M20 6 9 17l-5-5"/>',
        tone: '#007F6A',
      }
    : kind === 'cancelled'
    ? {
        pill: 'Agent authorization',
        title: 'Authorization cancelled',
        body: 'No access was granted. Close this tab and return to your agent.',
        badge: 'Cancelled',
        icon: '<path d="M18 6 6 18M6 6l12 12"/>',
        tone: '#71717A',
      }
    : {
        pill: 'Agent authorization',
        title: 'Authorization failed',
        body: detail ? escapeHtml(detail) : 'Close this tab and try again from your agent.',
        badge: 'Failed',
        icon: '<path d="M18 6 6 18M6 6l12 12"/>',
        tone: '#BE123C',
      };
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(copy.title)} — AgentSecrets</title>
<style>
*{box-sizing:border-box;margin:0}
body{min-height:100vh;background:#fff;color:#1B1B1B;font-family:helveticaNow,"Helvetica Neue",-apple-system,BlinkMacSystemFont,Arial,sans-serif;-webkit-font-smoothing:antialiased;display:flex;align-items:center;justify-content:center;padding:24px}
main{width:100%;max-width:400px}
img{width:38px;height:38px;object-fit:contain;display:block;margin-bottom:36px}
.pill{display:inline-flex;align-items:center;padding:4px 12px;border-radius:999px;background:rgba(0,94,80,.10);color:#005E50;font-size:10px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;margin-bottom:12px}
h1{font-size:26px;font-weight:600;letter-spacing:-.02em;line-height:1.2;margin-bottom:8px}
p{font-size:14px;line-height:1.6;color:#52525B;margin-bottom:28px}
.status{display:flex;align-items:center;gap:10px;height:48px;padding:0 18px;border-radius:999px;background:#F3F4F6;color:#3F3F46;font-size:14px;font-weight:500}
.status svg{flex:none;width:18px;height:18px;color:${copy.tone}}
.foot{margin-top:24px;font-size:12px;color:#A1A1AA}
</style></head><body><main>
<img src="${LOGOMARK_DATA_URI}" alt="AgentSecrets" width="38" height="38">
<span class="pill">${copy.pill}</span>
<h1>${escapeHtml(copy.title)}</h1>
<p>${copy.body}</p>
<div class="status"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${copy.icon}</svg><span>${copy.badge}</span></div>
<p class="foot">Secured by AgentSecrets · zero-knowledge credential infrastructure</p>
</main></body></html>`;
}

export class OAuthNotAvailable extends Error {
  constructor(server: string) {
    super(
      `OAuth is not available on ${server} yet (no oauth endpoints). ` +
        `Use the terminal flow instead: run \`agentsecrets login\`, then ` +
        `\`agentsecrets mcp auth.export > ~/.agentsecrets/mcp-token\` ` +
        `with mode 0600, and set AGENTSECRETS_TOKEN_FILE to that path. ` +
        `Then call auth_status to verify.`
    );
    this.name = 'OAuthNotAvailable';
  }
}

export interface OAuthEndpoints {
  authorization: string;
  token: string;
}

export interface TokenBundle {
  access_token: string;
  refresh_token: string | null;
  expires_at: string | null;
}

const CLIENT_ID = 'agentsecrets-mcp';
const LOOPBACK_HOST = '127.0.0.1';

function trimApiSuffix(base: string): string {
  return base.replace(/\/+$/, '').replace(/\/api$/, '');
}

async function fetchJson(url: string, init?: RequestInit, timeoutMs = 8000): Promise<{ status: number; json: unknown }> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: ctrl.signal });
    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }
    return { status: res.status, json };
  } finally {
    clearTimeout(t);
  }
}

/** Discover OAuth endpoints, falling back to the conventional paths. */
export async function discoverEndpoints(controlBase: string): Promise<OAuthEndpoints> {
  const root = trimApiSuffix(controlBase);
  try {
    const { status, json } = await fetchJson(`${root}/.well-known/oauth-authorization-server`);
    if (status === 200 && json && typeof json === 'object') {
      const m = json as Record<string, unknown>;
      if (typeof m['authorization_endpoint'] === 'string' && typeof m['token_endpoint'] === 'string') {
        return { authorization: m['authorization_endpoint'], token: m['token_endpoint'] };
      }
    }
  } catch {
    /* fall through to conventional paths */
  }
  // Probe the conventional authorize path before committing to it.
  // A 404/405 here (vs 200/302/400) means OAuth is not served yet.
  try {
    const { status } = await fetchJson(`${root}/oauth/authorize?client_id=${CLIENT_ID}`, undefined, 5000);
    if (status === 404) throw new OAuthNotAvailable(controlBase);
  } catch (e) {
    if (e instanceof OAuthNotAvailable) throw e;
    // Network failure is distinct from "not served": surface as-is.
    throw new Error(`OAuth discovery failed for ${controlBase}: ${e instanceof Error ? e.message : String(e)}`);
  }
  return { authorization: `${root}/oauth/authorize`, token: `${root}/oauth/token` };
}

export interface PendingLogin {
  authUrl: string;
  /** Resolves with the token bundle once the human completes browser approval. */
  done: Promise<TokenBundle>;
  cancel: () => void;
}

function base64url(b: Buffer): string {
  return b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Start a PKCE loopback login. Returns immediately with the URL for the
 * human; `done` settles when the callback arrives (or rejects on timeout /
 * error / explicit denial). The caller (auth_login tool) returns the URL
 * and instructions; auth_status reflects completion on the next call.
 */
export async function startLogin(
  endpoints: OAuthEndpoints,
  scopes: string[] = ['read', 'write'],
  timeoutMs = 10 * 60 * 1000
): Promise<PendingLogin> {
  const verifier = base64url(crypto.randomBytes(32));
  const challenge = base64url(crypto.createHash('sha256').update(verifier).digest());
  const state = base64url(crypto.randomBytes(16));

  let resolveDone!: (b: TokenBundle) => void;
  let rejectDone!: (e: Error) => void;
  const done = new Promise<TokenBundle>((res, rej) => {
    resolveDone = res;
    rejectDone = rej;
  });
  // Avoid unhandled rejection when the tool returns before completion.
  done.catch(() => undefined);

  const server = http.createServer();
  const cleanup = (): void => {
    clearTimeout(timer);
    server.close();
  };
  const timer = setTimeout(() => {
    cleanup();
    rejectDone(new Error('Login timed out after 10 minutes. Call auth_login again for a fresh URL.'));
  }, timeoutMs);
  timer.unref?.();

  server.on('request', (req, res) => {
    void (async () => {
      try {
        const url = new URL(req.url ?? '/', `http://${LOOPBACK_HOST}`);
        if (url.pathname !== '/callback') {
          res.writeHead(404, { 'Content-Type': 'text/plain' }).end('not found');
          return;
        }
        const err = url.searchParams.get('error');
        const code = url.searchParams.get('code');
        const returnedState = url.searchParams.get('state');
        if (err || !code) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(
            callbackHtml('cancelled')
          );
          cleanup();
          rejectDone(new Error(`Login was not approved (${err ?? 'no code returned'}).`));
          return;
        }
        if (returnedState !== state) {
          res.writeHead(400, { 'Content-Type': 'text/plain' }).end('state mismatch');
          cleanup();
          rejectDone(new Error('Login failed: state mismatch (possible CSRF). Try again.'));
          return;
        }
        const bundle = await exchangeCode(endpoints, code, redirectUri(), verifier);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(
          callbackHtml('success')
        );
        cleanup();
        resolveDone(bundle);
      } catch (e) {
        try {
          res.writeHead(500, { 'Content-Type': 'text/html; charset=utf-8' }).end(
            callbackHtml('error', e instanceof Error ? e.message : 'Login failed.')
          );
        } catch {
          /* already responding */
        }
        cleanup();
        rejectDone(e instanceof Error ? e : new Error(String(e)));
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, LOOPBACK_HOST, () => resolve());
  });
  const port = (server.address() as { port: number }).port;

  function redirectUri(): string {
    return `http://${LOOPBACK_HOST}:${port}/callback`;
  }

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: redirectUri(),
    scope: scopes.join(' '),
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });
  return {
    authUrl: `${endpoints.authorization}?${params.toString()}`,
    done,
    cancel: () => {
      cleanup();
      rejectDone(new Error('Login cancelled.'));
    },
  };
}

async function exchangeCode(
  endpoints: OAuthEndpoints,
  code: string,
  redirectUri: string,
  verifier: string
): Promise<TokenBundle> {
  const { status, json } = await fetchJson(
    endpoints.token,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: CLIENT_ID,
        code_verifier: verifier,
      }),
    },
    15000
  );
  if (status === 404) throw new OAuthNotAvailable(endpoints.token);
  if (status < 200 || status >= 300 || !json || typeof json !== 'object') {
    throw new Error(`Token exchange failed (status ${status}).`);
  }
  return toBundle(json as Record<string, unknown>, endpoints.token);
}

export async function refreshTokens(
  tokenUrl: string,
  refreshToken: string
): Promise<TokenBundle> {
  const { status, json } = await fetchJson(
    tokenUrl,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: CLIENT_ID }),
    },
    15000
  );
  if (status === 404) throw new OAuthNotAvailable(tokenUrl);
  if (status < 200 || status >= 300 || !json || typeof json !== 'object') {
    throw new Error('Refresh failed — the session may be revoked. Call auth_login again.');
  }
  const bundle = toBundle(json as Record<string, unknown>, tokenUrl);
  // Some servers omit a rotated refresh token: keep the old one.
  if (!bundle.refresh_token) bundle.refresh_token = refreshToken;
  return bundle;
}

function toBundle(m: Record<string, unknown>, tokenUrl: string): TokenBundle {
  const access = m['access_token'];
  if (typeof access !== 'string' || !access) throw new Error('Token response had no access_token.');
  const refresh = typeof m['refresh_token'] === 'string' ? m['refresh_token'] : null;
  let expiresAt: string | null = null;
  if (typeof m['expires_at'] === 'string') expiresAt = m['expires_at'];
  else if (typeof m['expires_in'] === 'number') expiresAt = new Date(Date.now() + m['expires_in'] * 1000).toISOString();
  return { access_token: access, refresh_token: refresh, expires_at: expiresAt };
}

export { CLIENT_ID };
