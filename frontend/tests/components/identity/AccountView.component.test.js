import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import AccountView from '../../../src/features/identity/AccountView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, flush, mountWithRouter, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const mfaOff = { supported: true, enabled: false, required: false, enrolment_required: false };
const mfaOn = { supported: true, enabled: true, required: false, recovery_codes_remaining: 10 };

const routes = (overrides = {}) => ({
  'GET /api/user/mfa': { body: mfaOff },
  'GET /api/user/sessions': { body: [] },
  'GET /api/tokens': { body: [] },
  'GET /api/user/me': { body: { id: 1, username: 'alice', is_admin: false } },
  ...overrides,
});

async function mountView(path = '/account', user = { id: 1, username: 'alice', is_admin: false }) {
  signIn(user);
  const mounted = await mountWithRouter(AccountView, { path });
  wrapper = mounted.wrapper;
  return mounted;
}

test('renders the page header and all four cards for a regular user (no admin link)', async () => {
  api = mockApi(routes());
  await mountView();
  assert.match(wrapper.text(), /Account & security/);
  assert.match(wrapper.text(), /Signed in as\s*alice/);
  assert.equal($(wrapper, 'a[href="/admin/identity"]'), null);
  assert.doesNotMatch(wrapper.text(), /Administrator/);
  for (const title of ['Two-factor authentication', 'Password', 'Active sessions', 'Personal access tokens']) {
    assert.ok($$(wrapper, 'h2').some((h) => h.textContent.trim() === title), title);
  }
  assert.equal(api.callsTo('GET', '/api/user/mfa').length, 1);
  assert.equal(api.callsTo('GET', '/api/user/me').length, 0, 'the user is already known');
  assert.deepEqual(api.unmatched, []);
});

test('administrators see the badge and a link to the identity settings', async () => {
  api = mockApi(routes());
  await mountView('/account', { id: 1, username: 'root', is_admin: true });
  assert.match(wrapper.text(), /Administrator/);
  assert.equal($(wrapper, 'a[href="/admin/identity"]').textContent.trim(), 'Identity settings');
});

test('loads the current user when it is not in shared state yet', async () => {
  api = mockApi(routes());
  signIn();
  sharedState.currentUser = null;
  const mounted = await mountWithRouter(AccountView, { path: '/account' });
  wrapper = mounted.wrapper;
  assert.equal(api.callsTo('GET', '/api/user/me').length, 1);
  assert.equal(sharedState.currentUser.username, 'alice');
  assert.match(wrapper.text(), /Signed in as\s*alice/);
});

test('shows the MFA load error and keeps the rest of the page usable', async () => {
  api = mockApi(routes({ 'GET /api/user/mfa': { status: 500, body: { error: 'mfa store unavailable' } } }));
  await mountView();
  assert.match(wrapper.text(), /mfa store unavailable/);
  assert.ok($(wrapper, '#idn-current-password'), 'the password form is still shown');
});

test('?enrol=mfa shows the warning banner and starts enrolment automatically', async () => {
  api = mockApi(routes({ 'POST /api/user/mfa/setup': { body: { secret: 'ABCDEFGH', account: 'alice', otpauth_uri: 'otpauth://totp/x' } } }));
  await mountView('/account?enrol=mfa');
  assert.match(wrapper.text(), /Two-factor authentication is required for your account/);
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 1);
  assert.ok($(wrapper, '#idn-mfa-code'));
});

test('the server flag enrolment_required also triggers the banner; without it no enrolment starts', async () => {
  api = mockApi(routes({
    'GET /api/user/mfa': { body: { ...mfaOff, enrolment_required: true } },
    'POST /api/user/mfa/setup': { body: { secret: 'ABCDEFGH', account: 'alice' } },
  }));
  await mountView();
  assert.match(wrapper.text(), /Two-factor authentication is required for your account/);
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 1);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes());
  await mountView();
  assert.doesNotMatch(wrapper.text(), /required for your account/);
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 0);
});

test('already-enabled MFA with ?enrol=mfa shows no banner and clears the query string', async () => {
  api = mockApi(routes({ 'GET /api/user/mfa': { body: mfaOn } }));
  const { router } = await mountView('/account?enrol=mfa');
  assert.doesNotMatch(wrapper.text(), /required for your account/);
  assert.deepEqual(router.currentRoute.value.query, {});
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 0);
});

test('SSO accounts do not get the password form', async () => {
  api = mockApi(routes({ 'GET /api/user/mfa': { body: { ...mfaOff, supported: false } } }));
  await mountView();
  assert.equal($(wrapper, '#idn-current-password'), null);
  assert.match(wrapper.text(), /password is managed by your identity provider/);
});

test('the tokens card asks for the password only when MFA is enabled', async () => {
  api = mockApi(routes({ 'GET /api/user/mfa': { body: mfaOn } }));
  await mountView();
  assert.ok($(wrapper, '#idn-token-password'));
  wrapper.unmount();
  api.restore();
  api = mockApi(routes());
  await mountView();
  assert.equal($(wrapper, '#idn-token-password'), null);
});

test('finishing MFA enrolment reloads the MFA status', async () => {
  let enabled = false;
  api = mockApi(routes({
    'GET /api/user/mfa': () => ({ body: enabled ? mfaOn : mfaOff }),
    'POST /api/user/mfa/setup': { body: { secret: 'ABCDEFGH', account: 'alice' } },
    'POST /api/user/mfa/enable': () => {
      enabled = true;
      return { body: { recovery_codes: ['x-1'] } };
    },
  }));
  await mountView();
  buttonByText(wrapper, 'Set up two-factor authentication').click();
  await flush();
  setValue($(wrapper, '#idn-mfa-code'), '123456');
  submit($(wrapper, '#idn-mfa-code').closest('form'));
  await flush();
  assert.equal(api.callsTo('GET', '/api/user/mfa').length, 2);
  assert.match(wrapper.text(), /Two-factor authentication is on/);
  assert.ok($(wrapper, '#idn-token-password'), 'tokens card now requires the password');
});
