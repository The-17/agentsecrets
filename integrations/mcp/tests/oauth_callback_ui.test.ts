import { test } from 'node:test';
import assert from 'node:assert/strict';
import { callbackHtml } from '../src/auth/oauth.js';

test('loopback callback pages use the real logomark and site styling', () => {
  const success = callbackHtml('success');
  assert.ok(success.includes('data:image/png;base64,'), 'embeds real logomark');
  assert.ok(success.includes('AgentSecrets connected'));
  assert.ok(success.includes('Agent authorization'));
  assert.ok(success.includes('border-radius:999px'), 'pill status row');
  assert.ok(success.includes('helveticaNow'), 'site font stack');
  assert.ok(!success.includes('as-card'), 'no bespoke card');

  const cancelled = callbackHtml('cancelled');
  assert.ok(cancelled.includes('Authorization cancelled'));
  assert.ok(cancelled.includes('No access was granted'));

  const failed = callbackHtml('error', '<script>alert(1)</script>');
  assert.ok(failed.includes('Authorization failed'));
  assert.ok(!failed.includes('<script>'), 'error detail is escaped');
});
