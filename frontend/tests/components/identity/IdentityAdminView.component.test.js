import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import IdentityAdminView from '../../../src/features/identity/IdentityAdminView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { deferred, $, $$, buttonByText, flush, installClipboard, mountWithRouter, removeClipboard, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  removeClipboard();
  resetState();
});

const settings = (over = {}, oidc = {}) => ({
  require_mfa_for_admins: true,
  local_login_disabled: false,
  local_login_forced_by_env: false,
  public_url: '',
  oidc: {
    enabled: false,
    name: 'Company SSO',
    issuer: 'https://idp.example.com',
    client_id: 'lh-client',
    has_client_secret: true,
    scopes: 'openid email',
    groups_claim: 'groups',
    allowed_email_domains: ['Example.com'],
    auto_provision: false,
    default_role_template: 0,
    group_team_map: [{ group: 'ops', team_id: 5 }],
    redirect_url: 'http://localhost:8000/api/auth/oidc/callback',
    ...oidc,
  },
  ...over,
});

const userRows = () => [
  { id: 1, username: 'root', is_admin: true, is_active: true },
  { id: 2, username: 'bob', is_admin: false, is_active: false },
];
const statuses = () => [
  { id: 1, mfa_enabled: true, active_sessions: 2, has_password: true, sso_linked: false, locked_until: null },
  { id: 2, mfa_enabled: false, active_sessions: 0, has_password: false, sso_linked: true, locked_until: new Date(Date.now() + 600000).toISOString() },
];

function routes(over = {}) {
  return {
    'GET /api/admin/identity/settings': { body: settings() },
    'GET /api/admin/teams': { body: [{ id: 5, name: 'Ops' }, { id: 6, name: 'Dev' }] },
    'GET /api/admin/role_templates': { body: [{ id: 3, name: 'Viewer' }] },
    'GET /api/admin/users': { body: { users: userRows(), page: 1, pages: 1 } },
    'GET /api/admin/identity/users': { body: statuses() },
    ...over,
  };
}

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(IdentityAdminView, { path: '/admin/identity' });
  wrapper = mounted.wrapper;
  return mounted;
}

const saveError = () => $(wrapper, 'form [role="alert"]')?.textContent.trim();
const userRow = (name) => $$(wrapper, 'tbody tr').find((r) => r.textContent.includes(name));
const puts = () => api.calls.filter((c) => c.method === 'PUT');

test('loads settings, teams, role templates and the first page of accounts', async () => {
  api = mockApi(routes());
  await mountView();
  assert.equal($(wrapper, '#idn-oidc-issuer').value, 'https://idp.example.com');
  assert.equal($(wrapper, '#idn-oidc-client').value, 'lh-client');
  assert.equal($(wrapper, '#idn-oidc-domains').value, 'Example.com');
  assert.equal($(wrapper, '#idn-oidc-secret').value, '', 'the stored secret is never shown');
  assert.match($(wrapper, '#idn-oidc-secret').placeholder, /stored/);
  assert.match(wrapper.text(), /http:\/\/localhost:8000\/api\/auth\/oidc\/callback/);
  assert.equal($(wrapper, '#idn-policy-title').closest('form').querySelector('input[type="checkbox"]').checked, true);
  assert.equal(api.callsTo('GET', '/api/admin/users')[0].query.page, '1');
  assert.equal(api.callsTo('GET', '/api/admin/identity/users')[0].query.ids, '1,2');
  assert.equal($$(wrapper, '#idn-oidc-role option').length, 2);
  assert.deepEqual(api.unmatched, []);
});

test('shows a loading state, then an error with no form when the settings request fails', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/identity/settings': async () => { await gate.promise; return { status: 403, body: { error: 'Administrator access required' } }; } }));
  await mountView();
  assert.match(wrapper.text(), /Loading/);
  gate.release();
  await flush();
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'Administrator access required');
  assert.equal($(wrapper, 'form'), null);
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 0, 'accounts are not requested');
});

test('an unreachable server is reported as an error', async () => {
  api = mockApi(routes({ 'GET /api/admin/identity/settings': { networkError: true } }));
  await mountView();
  assert.match($(wrapper, '[role="alert"]').textContent, /server is unreachable/);
});

test('shows the environment override banner and the account list with badges and sign-in labels', async () => {
  api = mockApi(routes({ 'GET /api/admin/identity/settings': { body: settings({ local_login_forced_by_env: true }) } }));
  await mountView();
  assert.match(wrapper.text(), /forced on by/);
  assert.match(userRow('root').textContent, /Admin/);
  assert.match(userRow('root').textContent, /Password/);
  assert.match(userRow('bob').textContent, /Deactivated/);
  assert.match(userRow('bob').textContent, /Locked/);
  assert.match(userRow('bob').textContent, /SSO/);
  assert.ok(buttonByText(userRow('bob'), 'Unlock'));
  assert.equal(buttonByText(userRow('root'), 'Unlock'), undefined);
});

test('accounts: empty list and list errors are rendered', async () => {
  api = mockApi(routes({ 'GET /api/admin/users': { body: { users: [], page: 1, pages: 1 } } }));
  await mountView();
  assert.match(wrapper.text(), /No accounts/);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/identity/users': { status: 500, body: { error: 'status lookup failed' } } }));
  await mountView();
  assert.match(wrapper.text(), /status lookup failed/);
  assert.equal($(wrapper, 'tbody'), null);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/users': { status: 403, body: { error: 'forbidden' } } }));
  await mountView();
  assert.match(wrapper.text(), /forbidden/);
});

test('saving sends the converted settings, keeps the stored secret, toasts and reloads', async () => {
  api = mockApi(routes({ 'PUT /api/admin/identity/settings': { body: {} } }));
  await mountView();
  setValue($(wrapper, '#idn-oidc-name'), '  Acme SSO ');
  setValue($(wrapper, '#idn-oidc-domains'), 'Acme.com\nB.org acme.com');
  setValue($(wrapper, '#idn-oidc-role'), '3');
  submit($(wrapper, 'form'));
  await flush();

  assert.equal(puts().length, 1);
  assert.deepEqual(puts()[0].json, {
    require_mfa_for_admins: true,
    local_login_disabled: false,
    public_url: '',
    oidc: {
      enabled: false,
      name: 'Acme SSO',
      issuer: 'https://idp.example.com',
      client_id: 'lh-client',
      scopes: 'openid email',
      groups_claim: 'groups',
      allowed_email_domains: ['acme.com', 'b.org'],
      auto_provision: false,
      default_role_template: 3,
      group_team_map: [{ group: 'ops', team_id: 5 }],
    },
  });
  assert.equal(sharedState.toast.title, 'Saved');
  assert.equal(api.callsTo('GET', '/api/admin/identity/settings').length, 2, 'settings reloaded after save');
});

test('a new client secret is sent; "remove the stored secret" disables the field and sends clear_client_secret', async () => {
  api = mockApi(routes({ 'PUT /api/admin/identity/settings': { body: {} } }));
  await mountView();
  setValue($(wrapper, '#idn-oidc-secret'), 'new-secret');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(puts()[0].json.oidc.client_secret, 'new-secret');
  assert.equal('clear_client_secret' in puts()[0].json.oidc, false);

  const clear = $$(wrapper, 'label.idn-check').find((l) => l.textContent.includes('Remove the stored secret')).querySelector('input');
  setValue(clear, true);
  await flush();
  assert.equal($(wrapper, '#idn-oidc-secret').disabled, true);
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(puts()[1].json.oidc.clear_client_secret, true);
  assert.equal('client_secret' in puts()[1].json.oidc, false);
});

test('save errors (validation, 403, network) are shown and the form keeps what was typed', async () => {
  let reply = { status: 400, body: { error: 'issuer must be an https URL' } };
  api = mockApi(routes({ 'PUT /api/admin/identity/settings': () => reply }));
  await mountView();
  setValue($(wrapper, '#idn-oidc-issuer'), 'http://bad');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(saveError(), 'issuer must be an https URL');
  assert.equal($(wrapper, '#idn-oidc-issuer').value, 'http://bad');
  assert.equal(api.callsTo('GET', '/api/admin/identity/settings').length, 1, 'no reload on failure');

  reply = { status: 403, body: { error: 'Administrator access required' } };
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(saveError(), 'Administrator access required');
  reply = { networkError: true };
  submit($(wrapper, 'form'));
  await flush();
  assert.match(saveError(), /unreachable/);
});

test('saving twice quickly sends one request and shows the busy label', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'PUT /api/admin/identity/settings': async () => { await gate.promise; return { body: {} }; } }));
  await mountView();
  submit($(wrapper, 'form'));
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Saving').disabled, true);
  submit($(wrapper, 'form'));
  gate.release();
  await flush();
  assert.equal(puts().length, 1);
});

test('turning password sign-in off needs SSO enabled and a second, confirming save', async () => {
  api = mockApi(routes({ 'PUT /api/admin/identity/settings': { body: {} } }));
  await mountView();
  const lockout = $$(wrapper, 'label.idn-check').find((l) => l.textContent.includes('Turn password sign-in off')).querySelector('input');
  assert.equal(lockout.disabled, true, 'needs single sign-on first');
  const sso = $$(wrapper, 'label.idn-check').find((l) => l.textContent.includes('Enable single sign-on')).querySelector('input');
  setValue(sso, true);
  await flush();
  assert.equal(lockout.disabled, false);
  setValue(lockout, true);
  await flush();

  submit($(wrapper, 'form'));
  await flush();
  assert.equal(puts().length, 0, 'the first save only asks for confirmation');
  assert.match(saveError() || wrapper.text(), /Password sign-in will be turned off/);
  assert.ok(buttonByText(wrapper, 'Confirm and save'));

  submit($(wrapper, 'form'));
  await flush();
  assert.equal(puts().length, 1);
  assert.equal(puts()[0].json.local_login_disabled, true);
  assert.equal(puts()[0].json.oidc.enabled, true);
});

test('disabling SSO again resets the password sign-in switch so it cannot lock everyone out', async () => {
  api = mockApi(routes({ 'GET /api/admin/identity/settings': { body: settings({ local_login_disabled: true }, { enabled: true }) }, 'PUT /api/admin/identity/settings': { body: {} } }));
  await mountView();
  const sso = $$(wrapper, 'label.idn-check').find((l) => l.textContent.includes('Enable single sign-on')).querySelector('input');
  setValue(sso, false);
  await flush();
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(puts()[0].json.local_login_disabled, false);
  assert.equal(puts()[0].json.oidc.enabled, false);
});

test('group → team mapping rows can be added, removed, and incomplete rows are not sent', async () => {
  api = mockApi(routes({ 'PUT /api/admin/identity/settings': { body: {} } }));
  await mountView();
  assert.equal($$(wrapper, '.idn-row').length, 1);
  buttonByText(wrapper, 'Add mapping').click();
  await flush();
  assert.equal($$(wrapper, '.idn-row').length, 2);
  setValue($(wrapper, '[aria-label="Provider group 2"]'), 'dev');
  submit($(wrapper, 'form'));
  await flush();
  assert.deepEqual(puts()[0].json.oidc.group_team_map, [{ group: 'ops', team_id: 5 }], 'a row without a team is dropped');

  await flush();
  buttonByText(wrapper, 'Add mapping').click();
  await flush();
  assert.equal($$(wrapper, '.idn-row').length, 2, 'the reload replaced the form with the saved mapping');
  setValue($(wrapper, '[aria-label="Provider group 2"]'), 'dev');
  setValue($(wrapper, '[aria-label="Team for group 2"]'), '6');
  await flush();
  submit($(wrapper, 'form'));
  await flush();
  assert.deepEqual(puts()[1].json.oidc.group_team_map, [{ group: 'ops', team_id: 5 }, { group: 'dev', team_id: 6 }]);

  $(wrapper, '[aria-label="Remove mapping 1"]').click();
  await flush();
  assert.equal($$(wrapper, '.idn-row').length, 0, 'the saved settings were reloaded with one row, which is now removed');
});

test('"Add mapping" is disabled when there are no teams to map to', async () => {
  api = mockApi(routes({ 'GET /api/admin/teams': { status: 500, body: { error: 'x' } } }));
  await mountView();
  assert.equal(buttonByText(wrapper, 'Add mapping').disabled, true);
});

test('the redirect URL can be copied; a clipboard failure is reported', async () => {
  api = mockApi(routes());
  const writes = installClipboard();
  await mountView();
  buttonByText(wrapper, 'Copy').click();
  await flush();
  assert.deepEqual(writes, ['http://localhost:8000/api/auth/oidc/callback']);
  assert.equal(sharedState.toast.title, 'Copied');
  removeClipboard();
  installClipboard(async () => { throw new Error('no'); });
  buttonByText(wrapper, 'Copy').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Copy failed');
});

test('testing the saved connection posts to the test endpoint and shows success or failure', async () => {
  let reply = { body: { ok: true, signing_keys: 2, token_endpoint: 'https://idp.example.com/token' } };
  api = mockApi(routes({ 'POST /api/admin/identity/oidc/test': () => reply }));
  await mountView();
  buttonByText(wrapper, 'Test saved connection').click();
  await flush();
  assert.match(wrapper.text(), /Connection works: 2 signing key\(s\), token endpoint https:\/\/idp\.example\.com\/token/);

  reply = { status: 502, body: { error: 'discovery failed' } };
  buttonByText(wrapper, 'Test saved connection').click();
  await flush();
  assert.match(wrapper.text(), /Connection test failed: discovery failed/);
  assert.equal(api.callsTo('POST', '/api/admin/identity/oidc/test').length, 2);
});

test('"Test saved connection" is disabled until an issuer has been saved', async () => {
  api = mockApi(routes({ 'GET /api/admin/identity/settings': { body: settings({}, { issuer: '' }) } }));
  await mountView();
  assert.equal(buttonByText(wrapper, 'Test saved connection').disabled, true);
});

test('Reset 2FA and Sign out everywhere are confirmed; Cancel sends nothing', async () => {
  api = mockApi(routes({
    'POST /api/admin/users/:id/mfa/reset': { body: {} },
    'DELETE /api/admin/users/:id/sessions': { body: {} },
  }));
  await mountView();
  assert.equal(buttonByText(userRow('bob'), 'Reset 2FA').disabled, true, 'bob has no 2FA');
  assert.equal(buttonByText(userRow('bob'), 'Sign out everywhere').disabled, true, 'bob has no sessions');

  buttonByText(userRow('root'), 'Reset 2FA').click();
  await flush();
  buttonByText(userRow('root'), 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'POST' && c.path.includes('/mfa/reset')).length, 0);

  buttonByText(userRow('root'), 'Reset 2FA').click();
  await flush();
  buttonByText(userRow('root'), 'Confirm').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/users/1/mfa/reset').length, 1);
  assert.equal(sharedState.toast.message, 'Two-factor authentication was reset.');
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 2, 'accounts reloaded');

  buttonByText(userRow('root'), 'Sign out everywhere').click();
  await flush();
  setValue($(userRow('root'), 'input[type="checkbox"]'), true);
  buttonByText(userRow('root'), 'Confirm').click();
  await flush();
  const del = api.calls.find((c) => c.method === 'DELETE');
  assert.equal(del.path, '/api/admin/users/1/sessions');
  assert.equal(del.query.include_tokens, 'true');
  assert.equal(sharedState.toast.message, 'The user was signed out everywhere.');

  buttonByText(userRow('root'), 'Sign out everywhere').click();
  await flush();
  buttonByText(userRow('root'), 'Confirm').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE')[1].query.include_tokens, undefined);
});

test('a failed account action reports the error and unlock works for locked accounts', async () => {
  let unlock = { body: {} };
  api = mockApi(routes({
    'POST /api/admin/users/:id/mfa/reset': { status: 403, body: { error: 'cannot reset your own 2FA' } },
    'POST /api/admin/users/:id/unlock': () => unlock,
  }));
  await mountView();
  buttonByText(userRow('root'), 'Reset 2FA').click();
  await flush();
  buttonByText(userRow('root'), 'Confirm').click();
  await flush();
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'cannot reset your own 2FA');

  unlock = { networkError: true };
  buttonByText(userRow('bob'), 'Unlock').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Action failed');
  unlock = { body: {} };
  buttonByText(userRow('bob'), 'Unlock').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/users/2/unlock').length, 2);
  assert.equal(sharedState.toast.title, 'Unlocked');
  assert.match(sharedState.toast.message, /bob can sign in again/);
});

test('pagination requests the next and previous page', async () => {
  api = mockApi(routes({
    'GET /api/admin/users': (req) => ({ body: { users: userRows(), page: Number(req.query.page), pages: 3 } }),
  }));
  await mountView();
  assert.match(wrapper.text(), /Page 1 of 3/);
  assert.equal(buttonByText(wrapper, 'Previous').disabled, true);
  buttonByText(wrapper, 'Next').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/users')[1].query.page, '2');
  assert.match(wrapper.text(), /Page 2 of 3/);
  buttonByText(wrapper, 'Previous').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/users')[2].query.page, '1');
});

test('the header Refresh button reloads settings and accounts', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/identity/settings').length, 2);
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 2);
});
