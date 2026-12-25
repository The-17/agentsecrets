import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { ServerContext } from '@modelcontextprotocol/server';
import { approvalRequest, isApproved, hasApprovalResponse, denialFor } from '../src/approval.js';

// The approval gate is the P0 boundary: a `confirm: true` argument is not
// proof of human consent, because a model supplies it itself. Only an answer
// that came back through the client's elicitation channel counts. These tests
// fail if that channel is widened or the gate is removed.

function ctxWith(inputResponses: unknown): ServerContext {
  // Build the smallest context shape the gate reads. The SDK owns the real
  // type; this cast keeps the test pinned to the public contract only.
  return { mcpReq: { inputResponses } } as unknown as ServerContext;
}

test('approvalRequest emits an elicitation, not a success result', () => {
  const result = approvalRequest('secrets_delete') as Record<string, unknown>;
  assert.equal(result['resultType'], 'input_required');
  assert.equal(result['isError'], undefined, 'an elicit request is not a tool refusal');
  const requests = result['inputRequests'] as Record<string, Record<string, unknown>>;
  const elicit = requests['confirm'] as Record<string, unknown>;
  assert.equal(elicit['method'], 'elicitation/create');
  const params = elicit['params'] as Record<string, unknown>;
  assert.match(String(params['message']), /Permanently delete this secret/);
  const schema = params['requestedSchema'] as Record<string, unknown>;
  assert.equal(schema['type'], 'object');
  const props = schema['properties'] as Record<string, { type: string }>;
  assert.equal(props['approve']?.['type'], 'boolean');
  assert.deepEqual(schema['required'], ['approve']);
});

test('approvalRequest is bound to the named tool in its prompt', () => {
  for (const tool of ['secrets_set', 'secrets_rotate', 'project_delete', 'agent_delete', 'agent_token_issue', 'agent_token_rotate']) {
    const result = approvalRequest(tool) as Record<string, unknown>;
    const requests = result['inputRequests'] as Record<string, Record<string, unknown>>;
    const elicit = requests['confirm'] as Record<string, unknown>;
    const params = elicit['params'] as Record<string, unknown>;
    assert.ok(String(params['message']).length > 20, `${tool}: prompt too short to inform the human`);
    assert.ok(!String(params['message']).includes('undefined'), `${tool}: unbound prompt`);
  }
});

test('approvalRequest warns explicitly when a shell command will execute', () => {
  const result = approvalRequest('secrets_rotate', true) as Record<string, unknown>;
  const requests = result['inputRequests'] as Record<string, Record<string, unknown>>;
  const elicit = requests['confirm'] as Record<string, unknown>;
  const params = elicit['params'] as Record<string, unknown>;
  assert.match(String(params['message']), /Run a shell command on this device/);
  const plain = approvalRequest('secrets_rotate') as Record<string, unknown>;
  const plainParams = ((plain['inputRequests'] as Record<string, Record<string, unknown>>)['confirm'] as Record<string, unknown>)['params'] as Record<string, unknown>;
  assert.ok(!String(plainParams['message']).includes('shell command'));
});

test('approvalRequest never embeds a value or a response body', () => {
  for (const tool of ['secrets_set', 'secrets_delete']) {
    const blob = JSON.stringify(approvalRequest(tool));
    assert.ok(!/secret_value|password|token_value|"content"/i.test(blob), `${tool}: leaked content into prompt`);
  }
});

test('isApproved accepts only an accepted elicitation with approve:true', () => {
  const good = ctxWith({ confirm: { action: 'accept', content: { approve: true } } });
  assert.equal(isApproved(good), true);
});

test('isApproved fails closed on a declined or cancelled answer', () => {
  for (const action of ['decline', 'cancel']) {
    const ctx = ctxWith({ confirm: { action, content: { approve: true } } });
    assert.equal(isApproved(ctx), false, `${action} must not count as approval`);
  }
});

test('isApproved fails closed when the human answered approve:false', () => {
  const ctx = ctxWith({ confirm: { action: 'accept', content: { approve: false } } });
  assert.equal(isApproved(ctx), false);
});

test('isApproved fails closed on missing, unrelated, or schema-invalid answers', () => {
  const cases: unknown[] = [
    undefined,
    {},
    { other: { action: 'accept', content: { approve: true } } },
    { confirm: { action: 'accept', content: { approve: 'yes' } } },
    { confirm: { action: 'accept', content: {} } },
    { confirm: { action: 'accept' } },
  ];
  for (const input of cases) {
    assert.equal(isApproved(ctxWith(input)), false, `must fail closed for ${JSON.stringify(input)}`);
  }
});

test('isApproved ignores a model-supplied confirm argument', () => {
  // A poisoned page can put confirm:true in the tool arguments. That channel
  // is not inputResponses and must never satisfy the gate.
  const ctx = ctxWith(undefined);
  (ctx as unknown as { arguments: unknown }).arguments = { confirm: true };
  assert.equal(isApproved(ctx), false);
});

test('hasApprovalResponse separates "not asked" from "answered, not approved"', () => {
  assert.equal(hasApprovalResponse(ctxWith(undefined)), false);
  assert.equal(hasApprovalResponse(ctxWith({})), false);
  // Any answer, including a decline or a schema-invalid one, counts as an
  // answer so the handler refuses once instead of re-issuing the request.
  assert.equal(hasApprovalResponse(ctxWith({ confirm: { action: 'decline' } })), true);
  assert.equal(hasApprovalResponse(ctxWith({ confirm: { action: 'cancel' } })), true);
  assert.equal(hasApprovalResponse(ctxWith({ confirm: { action: 'accept', content: { approve: false } } })), true);
  assert.equal(hasApprovalResponse(ctxWith({ confirm: { action: 'accept', content: { approve: 'yes' } } })), true);
});

test('denialFor names the tool and says nothing changed', () => {
  const msg = denialFor('secrets_delete');
  assert.match(msg, /secrets_delete/);
  assert.match(msg, /not approved/);
  assert.match(msg, /Nothing was changed/);
});
