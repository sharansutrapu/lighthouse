import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SetupHealthCard from '../../../src/features/onboarding/SetupHealthCard.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

async function mountCard() {
  const res = await h.mountWithRouter(SetupHealthCard, {});
  await flush();
  return res;
}

test('shows progress and links to the wizard and doctor while setup is incomplete', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ 'GET /api/setup/status': { body: { completed: 3, total: 7, dismissed: false } } });
  await mountCard();
  assert.equal(api.calls[0].path, '/api/setup/status');
  assert.match(bodyText(), /Setup Progress: 3 \/ 7 steps complete/);
  assert.deepEqual(qa('a').map((a) => [a.textContent.trim(), a.getAttribute('href')]), [['Open Setup Wizard', '/setup'], ['Run Doctor', '/doctor']]);
});

test('hidden when everything is done, nothing is configured, or the admin dismissed it', async () => {
  signIn(ADMIN);
  for (const body of [{ completed: 7, total: 7, dismissed: false }, { completed: 0, total: 0, dismissed: false }, { completed: 2, total: 7, dismissed: true }, {}]) {
    h.mockApi({ 'GET /api/setup/status': { body } });
    await mountCard();
    assert.equal(q('.lh-card'), null, JSON.stringify(body));
    await h.done();
    signIn(ADMIN);
  }
});

test('hidden before the status arrives and on 403 / 500 / offline', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ 'GET /api/setup/status': async () => { await g.wait(); return { body: { completed: 1, total: 4 } }; } });
  await h.mountWithRouter(SetupHealthCard, {});
  await flush();
  assert.equal(q('.lh-card'), null);
  await g.open();
  assert.ok(q('.lh-card'));
  await h.done();

  for (const route of [{ status: 403, body: { error: 'Forbidden' } }, { status: 500, body: {} }, { networkError: true }]) {
    signIn(ADMIN);
    h.mockApi({ 'GET /api/setup/status': route });
    await mountCard();
    assert.equal(q('.lh-card'), null);
    await h.done();
  }
});

test('feature registration only shows the card to admins and passes no required props', async () => {
  const { default: feature } = await import('../../../src/features/onboarding/index.js');
  const entry = feature.slots.find((s) => s.component === SetupHealthCard);
  assert.equal(entry.slot, 'dashboard-top');
  assert.equal(entry.visible({ is_admin: true }), true);
  assert.equal(entry.visible({ is_admin: false }), false);
  assert.equal(entry.visible(null), false);
  assert.deepEqual(SetupHealthCard.props ?? {}, {}, 'dashboard-top hands over an empty context');
});

test('unmounting before the answer arrives is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ 'GET /api/setup/status': async () => { await g.wait(); return { body: { completed: 1, total: 4 } }; } });
  const { wrapper } = await h.mountWithRouter(SetupHealthCard, {});
  wrapper.unmount();
  await g.open();
});
