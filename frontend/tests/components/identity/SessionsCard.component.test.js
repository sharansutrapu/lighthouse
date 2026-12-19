import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import SessionsCard from '../../../src/features/identity/SessionsCard.vue';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { deferred, $, $$, buttonByText, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const NOW = new Date().toISOString();
const sessions = () => [
  { id: 's1', current: true, user_agent: 'Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36', ip: '10.0.0.5', created_at: NOW, last_used_at: NOW, auth_method: 'mfa' },
  { id: 's/2', current: false, user_agent: 'curl/8.0', ip: '', created_at: NOW, last_used_at: NOW, auth_method: 'pat' },
];

async function mountCard() {
  signIn();
  secureStorage.setItem('refresh_token', 'r');
  const mounted = await mountWithRouter(SessionsCard, { path: '/account' });
  wrapper = mounted.wrapper;
  return mounted;
}

const rows = () => $$(wrapper, 'tbody tr');

test('lists sessions, marks the current one and shows the sign-in method', async () => {
  api = mockApi({ 'GET /api/user/sessions': { body: sessions() } });
  await mountCard();
  assert.equal(rows().length, 2);
  assert.match(rows()[0].textContent, /Chrome on Windows/);
  assert.match(rows()[0].textContent, /This session/);
  assert.match(rows()[0].textContent, /Password \+ 2FA/);
  assert.match(rows()[0].textContent, /10\.0\.0\.5/);
  assert.match(rows()[0].textContent, /Sign out/);
  assert.match(rows()[1].textContent, /curl/);
  assert.match(rows()[1].textContent, /Access token/);
  assert.match(rows()[1].textContent, /Revoke/);
  assert.equal(api.callsTo('GET', '/api/user/sessions').length, 1);
});

test('shows a loading state while the list is fetched', async () => {
  const gate = deferred();
  api = mockApi({ 'GET /api/user/sessions': async () => { await gate.promise; return { body: sessions() }; } });
  const mounted = await mountCard();
  assert.match(wrapper.text(), /Loading sessions/);
  assert.equal(buttonByText(wrapper, 'Refreshing').disabled, true);
  gate.release();
  await flush();
  assert.equal(rows().length, 2);
  assert.ok(mounted.router);
});

test('shows an empty state and disables sign-out-everywhere-else when there are no other sessions', async () => {
  api = mockApi({ 'GET /api/user/sessions': { body: [] } });
  await mountCard();
  assert.match(wrapper.text(), /No active sessions/);
  assert.equal(buttonByText(wrapper, 'Sign out everywhere else').disabled, true);

  api.restore();
  api = mockApi({ 'GET /api/user/sessions': { body: [sessions()[0]] } });
  wrapper.unmount();
  await mountCard();
  assert.equal(buttonByText(wrapper, 'Sign out everywhere else').disabled, true, 'only the current session exists');
});

test('load failures are shown: server error, 403 (MFA required), 401 and unreachable server', async () => {
  const cases = [
    [{ status: 500, body: { error: 'database down' } }, /database down/],
    [{ status: 403, body: { error: 'x' } }, /Finish setting up two-factor authentication/],
    [{ status: 401, body: { error: 'Authentication required' } }, /Authentication required/],
    [{ networkError: true }, /server is unreachable/],
  ];
  for (const [reply, expected] of cases) {
    api = mockApi({ 'GET /api/user/sessions': reply });
    await mountCard();
    assert.match($(wrapper, '[role="alert"]').textContent, expected);
    assert.equal($(wrapper, 'table'), null);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('revoking another session needs no confirmation, sends DELETE with an encoded id and reloads', async () => {
  let list = sessions();
  api = mockApi({
    'GET /api/user/sessions': () => ({ body: list }),
    'DELETE /api/user/sessions/:id': () => {
      list = [list[0]];
      return { status: 204 };
    },
  });
  await mountCard();
  rows()[1].querySelector('button').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE')[0].path, '/api/user/sessions/s%2F2');
  assert.equal(rows().length, 1);
  assert.equal(sharedState.toast.title, 'Session revoked');
  assert.equal(sharedState.toast.type, 'success');
  assert.ok(sharedState.currentUser, 'the current user stays signed in');
});

test('revoking the current session clears the local session and navigates to /login', async () => {
  api = mockApi({ 'GET /api/user/sessions': { body: sessions() }, 'DELETE /api/user/sessions/:id': { status: 204 } });
  const { router } = await mountCard();
  rows()[0].querySelector('button').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/user/sessions/s1').length, 1);
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('refresh_token'), null);
  assert.equal(sharedState.currentUser, null);
  assert.equal(router.currentRoute.value.path, '/login');
});

test('a failed revoke shows an error toast, keeps the row and the session', async () => {
  api = mockApi({ 'GET /api/user/sessions': { body: sessions() }, 'DELETE /api/user/sessions/:id': { status: 403, body: { error: 'not allowed' } } });
  const { router } = await mountCard();
  rows()[0].querySelector('button').click();
  await flush();
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'not allowed');
  assert.equal(rows().length, 2);
  assert.ok(secureStorage.getItem('token'));
  assert.equal(router.currentRoute.value.path, '/account');
  assert.equal(api.callsTo('GET', '/api/user/sessions').length, 1, 'no reload after a failure');
});

test('revoke buttons are disabled while a revoke is in flight so it cannot be sent twice', async () => {
  const gate = deferred();
  api = mockApi({ 'GET /api/user/sessions': { body: sessions() }, 'DELETE /api/user/sessions/:id': async () => { await gate.promise; return { status: 204 }; } });
  await mountCard();
  const button = rows()[1].querySelector('button');
  button.click();
  await flush(1);
  assert.equal(button.disabled, true);
  button.click();
  rows()[0].querySelector('button').click();
  gate.release();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 1);
});

test('"Sign out everywhere else" asks for confirmation; Cancel sends nothing, Confirm deletes the others', async () => {
  api = mockApi({
    'GET /api/user/sessions': { body: sessions() },
    'DELETE /api/user/sessions': { body: { revoked: 1 } },
  });
  await mountCard();
  buttonByText(wrapper, 'Sign out everywhere else').click();
  await flush();
  assert.ok(buttonByText(wrapper, 'Confirm: end 1 other session(s)'));
  buttonByText(wrapper, 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
  assert.ok(buttonByText(wrapper, 'Sign out everywhere else'));

  buttonByText(wrapper, 'Sign out everywhere else').click();
  await flush();
  buttonByText(wrapper, 'Confirm: end 1').click();
  await flush();
  const deletes = api.calls.filter((c) => c.method === 'DELETE');
  assert.equal(deletes.length, 1);
  assert.equal(deletes[0].path, '/api/user/sessions');
  assert.equal(sharedState.toast.title, 'Signed out');
  assert.match(sharedState.toast.message, /1 other session/);
  assert.ok(buttonByText(wrapper, 'Sign out everywhere else'), 'confirmation closes');
  assert.equal(api.callsTo('GET', '/api/user/sessions').length, 2, 'list reloaded');
});

test('a failing bulk sign-out reports the error and closes the confirmation', async () => {
  api = mockApi({ 'GET /api/user/sessions': { body: sessions() }, 'DELETE /api/user/sessions': { networkError: true } });
  await mountCard();
  buttonByText(wrapper, 'Sign out everywhere else').click();
  await flush();
  buttonByText(wrapper, 'Confirm: end 1').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Could not sign out other sessions');
  assert.equal(sharedState.toast.type, 'error');
  assert.ok(buttonByText(wrapper, 'Sign out everywhere else'));
});

test('Refresh reloads the list and is disabled while it runs, so requests cannot pile up', async () => {
  const gate = deferred();
  let call = 0;
  api = mockApi({
    'GET /api/user/sessions': async () => {
      call += 1;
      if (call === 1) return { body: sessions() };
      await gate.promise;
      return { body: [sessions()[0]] };
    },
  });
  await mountCard();
  assert.equal(rows().length, 2);
  buttonByText(wrapper, 'Refresh').click();
  await flush(1);
  const busy = buttonByText(wrapper, 'Refreshing');
  assert.equal(busy.disabled, true);
  busy.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('GET', '/api/user/sessions').length, 2);
  assert.equal(rows().length, 1);
});

