import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { authLogout, authLogoutSchema } from '../src/tools/auth.js';
import { loadSession, saveSession } from '../src/auth/session.js';
import { emptySession, type PinnedIdentity } from '../src/resolver/types.js';
import type { CallCtx } from '../src/resolver/index.js';

const SAVED_HOME = process.env['AGENTSECRETS_HOME'];

function pin(): PinnedIdentity {
  return {
    registration_id: 'areg_test',
    agent_name: 'test-agent',
    token: 'agt_test_secret',
    label: 'mcp-bridge',
    pinned_at: '2026-01-01T00:00:00.000Z',
    workspace_id: 'ws-1',
    project_id: null,
    environment: null,
    scope_source: 'registration',
  };
}

function makeCall(url: string): CallCtx {
  return {
    mode: { mode: 'cloud', binary: null },
    creds: { token: 'a.b.c', tokenKind: 'jwt', tokenSource: 'test', agentToken: null },
    ctx: { project: null, workspace: null, env: { name: 'production', source: 'test' } },
    dir: os.tmpdir(),
    server: { url, source: 'AGENTSECRETS_SERVER_URL' },
    resolverBase: 'https://resolver.agentsecrets.tech',
  } as unknown as CallCtx;
}

async function withServer(status: number, body: string, fn: (url: string) => Promise<void>): Promise<void> {
  const server = http.createServer((_req, res) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(body);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('no local address');
  try {
    await fn(`http://127.0.0.1:${addr.port}`);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

test('auth_logout has no model-controlled revoke flag', () => {
  assert.deepEqual(Object.keys(authLogoutSchema.shape), []);
  // An injected revoke:false is stripped, so a model cannot downgrade logout.
  assert.deepEqual(authLogoutSchema.parse({ revoke: false }), {});
});

test('auth_logout leaves the session intact when revocation fails', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'as-logout-home-'));
  process.env['AGENTSECRETS_HOME'] = home;
  const session = emptySession();
  session.identities['ws-1'] = pin();
  saveSession(session);

  try {
    await withServer(500, '{"detail":"boom"}', async (url) => {
      const result = await authLogout(makeCall(url), {});
      assert.equal(result.isError, true);
      assert.match(result.content[0]?.text ?? '', /did not complete/);
      assert.match(result.content[0]?.text ?? '', /left intact/);
    });
    // Still pinned: the user can retry instead of owning a live orphan token.
    assert.ok(loadSession().identities['ws-1'], 'session must survive a failed revocation');
  } finally {
    if (SAVED_HOME === undefined) delete process.env['AGENTSECRETS_HOME'];
    else process.env['AGENTSECRETS_HOME'] = SAVED_HOME;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('auth_logout wipes the session after revocation succeeds', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'as-logout-home-'));
  process.env['AGENTSECRETS_HOME'] = home;
  const session = emptySession();
  session.identities['ws-1'] = pin();
  saveSession(session);

  try {
    await withServer(200, '{"data":[]}', async (url) => {
      const result = await authLogout(makeCall(url), {});
      assert.notEqual(result.isError, true);
      assert.match(result.content[0]?.text ?? '', /logged_out/);
    });
    assert.deepEqual(loadSession(), emptySession());
  } finally {
    if (SAVED_HOME === undefined) delete process.env['AGENTSECRETS_HOME'];
    else process.env['AGENTSECRETS_HOME'] = SAVED_HOME;
    fs.rmSync(home, { recursive: true, force: true });
  }
});
