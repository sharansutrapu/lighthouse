import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SetupWizardView from '../../../src/features/onboarding/SetupWizardView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const STATUS = '/api/setup/status';
const step = (id, over = {}) => ({ id, title: `Step ${id}`, detail: `Detail ${id}`, done: false, required: false, route: '', ...over });
const body = (over = {}) => ({
  dismissed: false,
  steps: [
    step('admin_account', { done: false, required: true, route: '/settings' }),
    step('backup', { done: true, route: '/backups' }),
    step('alerts', { route: '/alerts' }),
    step('hardening', { route: '/settings' }),
    step('noroute'),
  ],
  ...over,
});
async function mountWizard() {
  const res = await h.mountWithRouter(SetupWizardView, {});
  await flush();
  return res;
}

test('renders progress, steps, required badges, done state and mapped configure links', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`GET ${STATUS}`]: { body: body() } });
  await mountWizard();
  assert.equal(api.calls[0].path, STATUS);
  const bar = q('[role="progressbar"]');
  assert.equal(bar.getAttribute('aria-valuenow'), '20');
  assert.equal(q('.lh-progress-bar').style.width, '20%');
  assert.match(bodyText(), /1 of 5 completed \(20%\)/);
  const rows = qa('.lh-row');
  assert.equal(rows.length, 5);
  assert.match(rows[0].textContent, /Required/);
  assert.match(rows[0].textContent, /\(not done\)/);
  assert.match(rows[1].textContent, /\(done\)/);
  assert.equal(rows[1].querySelector('a'), null, 'completed steps have no Configure link');
  assert.equal(rows[0].querySelector('a').getAttribute('href'), '/account', '/settings for the admin account step is the account page');
  assert.equal(rows[2].querySelector('a').getAttribute('href'), '/alerts');
  assert.equal(rows[3].querySelector('a').getAttribute('href'), '/admin', 'other /settings steps point at the admin control center');
  assert.equal(rows[4].querySelector('a'), null);
});

test('an empty step list is explained', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${STATUS}`]: { body: { steps: [] } } });
  await mountWizard();
  assert.match(bodyText(), /There are no setup steps\./);
  assert.match(bodyText(), /0 of 0 completed \(0%\)/);
});

test('loading state, then errors (403, 500, offline) with Retry', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'err';
  const api = h.mockApi({
    [`GET ${STATUS}`]: async () => {
      await g.wait();
      return mode === 'err' ? { status: 500, body: { error: 'setup store unavailable' } } : mode === 'net' ? { networkError: true } : mode === 'forbidden' ? { status: 403, body: { error: 'Forbidden' } } : { body: body() };
    },
  });
  await h.mountWithRouter(SetupWizardView, {});
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading/);
  await g.open();
  assert.match(q('[role="alert"]').textContent, /setup store unavailable/);
  assert.equal(q('[role="progressbar"]'), null);
  mode = 'forbidden';
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /Forbidden/);
  mode = 'net';
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Retry'));
  assert.equal(q('[role="alert"]'), null);
  assert.ok(q('[role="progressbar"]'));
  assert.equal(api.callsTo('GET', STATUS).length, 4);
});

test('non-admins see no dismiss / re-open controls', async () => {
  signIn(VIEWER);
  h.mockApi({ [`GET ${STATUS}`]: { body: body() } });
  await mountWizard();
  assert.equal(buttonByText('Dismiss Wizard'), undefined);
  assert.equal(buttonByText('Re-open Wizard'), undefined);
});

test('admin: Dismiss posts /dismiss once, toasts and flips to Re-open; Re-open posts /reopen', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({
    [`GET ${STATUS}`]: { body: body() },
    'POST /api/setup/dismiss': async () => { await g.wait(); return { body: {} }; },
    'POST /api/setup/reopen': { body: {} },
  });
  await mountWizard();
  await click(buttonByText('Dismiss Wizard'));
  assert.equal(buttonByText('Dismiss Wizard').disabled, true);
  await click(buttonByText('Dismiss Wizard'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/setup/dismiss').length, 1);
  assert.equal(sharedState.toast.title, 'Wizard dismissed');
  assert.equal(buttonByText('Dismiss Wizard'), undefined);
  await click(buttonByText('Re-open Wizard'));
  assert.equal(api.callsTo('POST', '/api/setup/reopen').length, 1);
  assert.equal(sharedState.toast.title, 'Wizard re-opened');
  assert.ok(buttonByText('Dismiss Wizard'));
});

test('a dismissed wizard starts with Re-open; failures keep the state and toast the error', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`GET ${STATUS}`]: { body: body({ dismissed: true }) }, 'POST /api/setup/reopen': { status: 403, body: { error: 'Admins only' } } });
  await mountWizard();
  assert.equal(buttonByText('Dismiss Wizard'), undefined);
  await click(buttonByText('Re-open Wizard'));
  assert.equal(sharedState.toast.title, 'Update failed');
  assert.equal(sharedState.toast.message, 'Admins only');
  assert.equal(sharedState.toast.type, 'error');
  assert.ok(buttonByText('Re-open Wizard'), 'state is unchanged after a failure');
  assert.equal(buttonByText('Re-open Wizard').disabled, false);
  assert.equal(api.callsTo('POST', '/api/setup/reopen').length, 1);
});

test('a network failure while dismissing toasts the unreachable message', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${STATUS}`]: { body: body() }, 'POST /api/setup/dismiss': { networkError: true } });
  await mountWizard();
  await click(buttonByText('Dismiss Wizard'));
  assert.match(sharedState.toast.message, /unreachable/);
  assert.ok(buttonByText('Dismiss Wizard'));
});

test('unmounting during load is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${STATUS}`]: async () => { await g.wait(); return { body: body() }; } });
  const { wrapper } = await h.mountWithRouter(SetupWizardView, {});
  wrapper.unmount();
  await g.open();
});
