import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import PasswordCard from '../../../src/features/identity/PasswordCard.vue';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { deferred, $, buttonByText, flush, mountWithRouter, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

async function mountCard(props = {}) {
  signIn({ id: 7, username: 'alice', is_admin: false });
  secureStorage.setItem('refresh_token', 'refresh-1');
  secureStorage.setItem('user', { id: 7 });
  const mounted = await mountWithRouter(PasswordCard, { props, path: '/account' });
  wrapper = mounted.wrapper;
  return mounted;
}

function fill(current, next, confirm) {
  setValue($(wrapper, '#idn-current-password'), current);
  setValue($(wrapper, '#idn-new-password'), next);
  setValue($(wrapper, '#idn-confirm-password'), confirm);
}

const errorText = () => $(wrapper, '[role="alert"]')?.textContent.trim();

test('renders the three password fields and an enabled submit button', async () => {
  await mountCard();
  assert.ok($(wrapper, '#idn-current-password'));
  assert.ok($(wrapper, '#idn-new-password'));
  assert.ok($(wrapper, '#idn-confirm-password'));
  assert.equal(buttonByText(wrapper, 'Change password').disabled, false);
  assert.equal(errorText(), undefined);
});

test('SSO accounts see an explanation instead of the form', async () => {
  await mountCard({ supported: false });
  assert.equal($(wrapper, 'form'), null);
  assert.match(wrapper.text(), /single sign-on/);
});

test('client-side validation rejects short, over-long and mismatched passwords without calling the API', async () => {
  api = mockApi({});
  await mountCard();

  fill('old-password', 'short', 'short');
  submit($(wrapper, 'form'));
  await flush();
  assert.match(errorText(), /at least 8 characters/);

  fill('old-password', 'é'.repeat(37), 'é'.repeat(37));
  submit($(wrapper, 'form'));
  await flush();
  assert.match(errorText(), /at most 72 bytes/);

  fill('old-password', 'long-enough-1', 'long-enough-2');
  submit($(wrapper, 'form'));
  await flush();
  assert.match(errorText(), /do not match/);

  assert.equal(api.calls.length, 0);
  assert.ok(secureStorage.getItem('token'), 'session is untouched');
});

test('a valid change posts the form-encoded passwords, ends the local session and goes to /login', async () => {
  api = mockApi({ 'POST /api/user/change-password': { status: 200, body: { ok: true } } });
  const { router } = await mountCard();

  fill('old-password', 'brand-new-pass', 'brand-new-pass');
  submit($(wrapper, 'form'));
  await flush();

  const [call] = api.callsTo('POST', '/api/user/change-password');
  assert.equal(api.calls.length, 1);
  assert.equal(call.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.deepEqual(Object.fromEntries(new URLSearchParams(call.body)), { password: 'brand-new-pass', current_password: 'old-password' });
  assert.match(call.headers.authorization, /^Bearer /);
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('refresh_token'), null);
  assert.equal(secureStorage.getItem('user'), null);
  assert.equal(sharedState.currentUser, null);
  assert.equal(router.currentRoute.value.path, '/login');
  assert.equal(sharedState.toast.title, 'Password updated');
  assert.equal($(wrapper, '#idn-new-password').value, '', 'fields are cleared');
});

test('a wrong current password (401) is shown as a form error and keeps the session, without a retry', async () => {
  api = mockApi({ 'POST /api/user/change-password': { status: 401, body: { error: 'Current password is incorrect' } } });
  const { router } = await mountCard();

  fill('wrong', 'brand-new-pass', 'brand-new-pass');
  submit($(wrapper, 'form'));
  await flush();

  assert.equal(errorText(), 'Current password is incorrect');
  assert.equal(api.callsTo('POST', '/api/user/change-password').length, 1);
  assert.ok(secureStorage.getItem('token'));
  assert.ok(sharedState.currentUser);
  assert.equal(router.currentRoute.value.path, '/account');
  assert.equal(buttonByText(wrapper, 'Change password').disabled, false, 'user can try again');
});

test('a server validation error (400) and a missing error body fall back to readable text', async () => {
  let reply = { status: 400, body: { error: 'Password is too common' } };
  api = mockApi({ 'POST /api/user/change-password': () => reply });
  await mountCard();

  fill('old-password', 'brand-new-pass', 'brand-new-pass');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(errorText(), 'Password is too common');

  reply = { status: 500, body: {} };
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(errorText(), 'The password could not be changed.');
  assert.ok(secureStorage.getItem('token'));
});

test('a 403 response is reported and does not sign the user out', async () => {
  api = mockApi({ 'POST /api/user/change-password': { status: 403, body: { error: 'Forbidden' } } });
  await mountCard();
  fill('old-password', 'brand-new-pass', 'brand-new-pass');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(errorText(), 'Forbidden');
  assert.ok(secureStorage.getItem('token'));
});

test('a network failure shows an unreachable message and re-enables the button', async () => {
  api = mockApi({ 'POST /api/user/change-password': { networkError: true } });
  await mountCard();
  fill('old-password', 'brand-new-pass', 'brand-new-pass');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(errorText(), 'The server could not be reached.');
  assert.equal(buttonByText(wrapper, 'Change password').disabled, false);
  assert.ok(secureStorage.getItem('token'));
});

test('while the request is running the button is disabled and a second submit sends nothing', async () => {
  const gate = deferred();
  api = mockApi({ 'POST /api/user/change-password': async () => { await gate.promise; return { body: {} }; } });
  await mountCard();
  fill('old-password', 'brand-new-pass', 'brand-new-pass');
  submit($(wrapper, 'form'));
  await flush(1);
  const busy = buttonByText(wrapper, 'Changing');
  assert.ok(busy, 'shows the busy label');
  assert.equal(busy.disabled, true);
  submit($(wrapper, 'form'));
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/user/change-password').length, 1);
});

test('a new error replaces the previous one when the form is submitted again', async () => {
  api = mockApi({ 'POST /api/user/change-password': { status: 401, body: { error: 'Current password is incorrect' } } });
  await mountCard();
  fill('wrong', 'short', 'short');
  submit($(wrapper, 'form'));
  await flush();
  assert.match(errorText(), /at least 8/);
  fill('wrong', 'brand-new-pass', 'brand-new-pass');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(errorText(), 'Current password is incorrect');
});
