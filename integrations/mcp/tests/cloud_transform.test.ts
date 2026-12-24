import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { cloudTransform, ApiError } from '../src/resolver/client.js';
import { secretCrypto, RESOLVER_BASE_URL } from '../src/resolver/index.js';
import { encryptSecret, decryptSecret } from '../src/crypto.js';
import type { CallCtx } from '../src/resolver/index.js';

function installFetch(handler: (url: string, init: any) => Response) {
  const prev = globalThis.fetch;
  globalThis.fetch = (async (url: any, init: any) => handler(String(url), init)) as any;
  return () => { globalThis.fetch = prev; };
}

function callCtx(workspaceKey: Buffer | null): CallCtx {
  return {
    mode: { mode: 'cloud', binary: null, bridgeVersion: '1.2.0', reason: 'test' },
    creds: {
      token: 'header.payload.signature',
      tokenKind: 'jwt',
      tokenSource: 'test',
      agentToken: null,
      agentId: null,
      sessionToken: null,
      workspaceKey,
      workspaceKeySource: null,
    },
    ctx: {
      creds: null as any,
      server: { url: 'https://api.agentsecrets.tech/api', source: 'default' },
      env: { name: 'production', source: 'test' },
      project: null,
      workspaceId: 'ws-test',
      proxyPort: null,
      cwd: '/tmp',
    },
    dir: '/tmp',
    server: { url: 'https://api.agentsecrets.tech/api', source: 'default' },
    resolverBase: RESOLVER_BASE_URL,
  };
}

test('cloudTransform delegates encryption to the resolver with explicit scope', async () => {
  let seenUrl = '';
  let seenInit: any = null;
  const restore = installFetch((url, init) => {
    seenUrl = url;
    seenInit = init;
    return new Response(JSON.stringify({ op: 'decrypt', values: ['plain-a', 'plain-b'] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  });
  try {
    const out = await cloudTransform('https://resolver.example', 'jwt', 'ws-test', 'decrypt', ['ct-a', 'ct-b']);
    assert.deepEqual(out, ['plain-a', 'plain-b']);
    assert.equal(seenUrl, 'https://resolver.example/v1/secrets/transform');
    assert.equal(seenInit.method, 'POST');
    assert.equal(seenInit.headers.Authorization, 'Bearer jwt');
    assert.equal(seenInit.headers['X-AS-Workspace-ID'], 'ws-test');
    assert.deepEqual(JSON.parse(seenInit.body), { op: 'decrypt', values: ['ct-a', 'ct-b'] });
  } finally {
    restore();
  }
});

test('cloudTransform rejects an incomplete envelope', async () => {
  const restore = installFetch(() => new Response(JSON.stringify({ op: 'encrypt', values: ['a'] }), { status: 200 }));
  try {
    await cloudTransform('https://resolver.example', 'jwt', 'ws-test', 'encrypt', ['a', 'b']);
    assert.fail('expected an error');
  } catch (e) {
    assert.ok(e instanceof ApiError);
    assert.match((e as ApiError).message, /incomplete transform response/i);
  } finally {
    restore();
  }
});

test('secretCrypto delegates to the resolver in cloud mode and stays local when a key exists', async () => {
  let hits = 0;
  const restore = installFetch(() => {
    hits++;
    return new Response(JSON.stringify({ op: 'encrypt', values: ['delegated-ct'] }), { status: 200 });
  });
  try {
    const out = await secretCrypto(callCtx(null)).encryptMany(['secret-value']);
    assert.deepEqual(out, ['delegated-ct']);
    assert.equal(hits, 1);

    const key = Buffer.alloc(32, 7);
    const ct = await secretCrypto(callCtx(key)).encryptMany(['secret-value']);
    assert.equal(decryptSecret(ct[0]!, key), 'secret-value');
    assert.equal(encryptSecret('secret-value', key).length > 0, true);
    assert.equal(hits, 1);
  } finally {
    restore();
  }
});
