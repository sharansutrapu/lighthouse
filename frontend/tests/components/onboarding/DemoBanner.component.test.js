import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import DemoBanner from '../../../src/features/onboarding/DemoBanner.vue';
import { harness, signIn, ADMIN, bodyText, q, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

test('shows the read-only notice only when the server reports demo mode', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ 'GET /api/config': { body: { demo_mode: true } } });
  h.mount(DemoBanner);
  assert.equal(q('[role="status"]'), null, 'hidden until the config arrives');
  await flush();
  assert.equal(api.calls.length, 1);
  assert.match(q('[role="status"]').textContent, /Demo Mode: Read-only sandbox environment\. Mutating actions are disabled\./);
});

test('not shown in normal mode, on errors (401/403/500) or when offline', async () => {
  signIn(ADMIN);
  for (const route of [
    { body: { demo_mode: false } },
    { body: {} },
    { status: 403, body: { error: 'Forbidden' } },
    { status: 500, body: { error: 'boom' } },
    { networkError: true },
  ]) {
    h.mockApi({ 'GET /api/config': route });
    h.mount(DemoBanner);
    await flush();
    assert.equal(q('[role="status"]'), null);
    await h.done();
    signIn(ADMIN);
  }
});

test('a 401 on the config call ends the session through the shared handler', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/config': { status: 401, body: { error: 'Authentication required' } } });
  h.mount(DemoBanner);
  await flush();
  assert.equal(q('[role="status"]'), null);
  assert.equal(h.sessionLost, 1);
});

test('unmounting before the answer arrives is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ 'GET /api/config': async () => { await g.wait(); return { body: { demo_mode: true } }; } });
  const w = h.mount(DemoBanner);
  await flush();
  w.unmount();
  await g.open();
  assert.doesNotMatch(bodyText(), /Demo Mode/);
});
