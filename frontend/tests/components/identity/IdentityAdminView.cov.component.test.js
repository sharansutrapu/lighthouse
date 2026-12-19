import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import IdentityAdminView from '../../../src/features/identity/IdentityAdminView.vue';
import { deferred, $, $$, buttonByText, flush, mountWithRouter, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const settings = (oidc = {}, over = {}) => ({
  require_mfa_for_admins: false,
  local_login_disabled: false,
  local_login_forced_by_env: false,
  public_url: '',
  oidc: {
    enabled: true,
    name: 'SSO',
    issuer: 'https://idp.example.com',
    client_id: 'cid',
    has_client_secret: false,
    scopes: 'openid',
    groups_claim: 'groups',
    allowed_email_domains: [],
    auto_provision: false,
    default_role_template: 0,
    group_team_map: [],
    redirect_url: 'http://localhost:8000/cb',
    ...oidc,
  },
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/admin/identity/settings': { body: settings() },
    'GET /api/admin/teams': { body: [{ id: 5, name: 'Ops' }] },
    'GET /api/admin/role_templates': { body: [{ id: 3, name: 'Viewer' }] },
    'GET /api/admin/users': { body: { users: [{ id: 1, username: 'root', is_admin: true, is_active: true }], page: 1, pages: 1 } },
    'GET /api/admin/identity/users': { body: [{ id: 1, mfa_enabled: false, active_sessions: 0, has_password: true, sso_linked: false, locked_until: null }] },
    'PUT /api/admin/identity/settings': { body: {} },
    ...over,
  };
}

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(IdentityAdminView, { path: '/admin/identity' });
  wrapper = mounted.wrapper;
  return mounted;
}

test('every settings field is editable and saved with its new value', async () => {
  api = mockApi(routes({ 'GET /api/admin/identity/settings': { body: settings({ auto_provision: false }) } }));
  await mountView();
  const [mfa] = $$(wrapper, 'form input[type="checkbox"]');
  setValue(mfa, true);
  setValue($(wrapper, '#idn-oidc-client'), 'new-client');
  setValue($(wrapper, '#idn-oidc-scopes'), 'openid groups');
  setValue($(wrapper, '#idn-oidc-groups'), 'roles');
  setValue($(wrapper, '#idn-public-url'), 'https://lh.example.com');
  setValue($(wrapper, '#idn-oidc-domains'), 'a.com\nb.com');
  const auto = $$(wrapper, 'form input[type="checkbox"]').find((c) => c.closest('label').textContent.includes('Create accounts'));
  setValue(auto, true);
  await flush();
  submit($(wrapper, 'form'));
  await flush();
  const sent = api.callsTo('PUT', '/api/admin/identity/settings')[0].json;
  assert.equal(sent.require_mfa_for_admins, true);
  assert.equal(sent.public_url, 'https://lh.example.com');
  assert.equal(sent.oidc.client_id, 'new-client');
  assert.equal(sent.oidc.scopes, 'openid groups');
  assert.equal(sent.oidc.groups_claim, 'roles');
  assert.equal(sent.oidc.auto_provision, true);
  assert.deepEqual(sent.oidc.allowed_email_domains, ['a.com', 'b.com']);
});

test('without a stored secret the secret box invites an optional one and offers no removal', async () => {
  api = mockApi(routes());
  await mountView();
  assert.equal($(wrapper, '#idn-oidc-secret').getAttribute('placeholder'), 'Optional for public clients');
  assert.doesNotMatch(wrapper.text(), /Remove the stored secret/);
});

test('with a stored secret the placeholder says so and removing it disables the box', async () => {
  api = mockApi(routes({ 'GET /api/admin/identity/settings': { body: settings({ has_client_secret: true }) } }));
  await mountView();
  assert.match($(wrapper, '#idn-oidc-secret').getAttribute('placeholder'), /stored/);
  const remove = $$(wrapper, 'input[type="checkbox"]').find((c) => c.closest('label').textContent.includes('Remove the stored secret'));
  setValue(remove, true);
  await flush();
  assert.equal($(wrapper, '#idn-oidc-secret').disabled, true);
});

test('sign-in labels cover password+SSO and accounts with no sign-in method', async () => {
  api = mockApi(routes({
    'GET /api/admin/users': { body: { users: [{ id: 1, username: 'both', is_active: true }, { id: 2, username: 'none', is_active: true }, { id: 3, username: 'sso', is_active: true }], page: 1, pages: 1 } },
    'GET /api/admin/identity/users': {
      body: [
        { id: 1, mfa_enabled: false, active_sessions: 0, has_password: true, sso_linked: true },
        { id: 2, mfa_enabled: false, active_sessions: 0, has_password: false, sso_linked: false },
        { id: 3, mfa_enabled: false, active_sessions: 0, has_password: false, sso_linked: true },
      ],
    },
  }));
  await mountView();
  const cells = $$(wrapper, 'tbody tr').map((r) => r.querySelectorAll('td')[2].textContent.trim());
  assert.deepEqual(cells, ['Password + SSO', 'None', 'SSO']);
});

test('team and role template lists that fail or come back empty leave the selects usable', async () => {
  api = mockApi(routes({
    'GET /api/admin/teams': { status: 500, body: { error: 'teams down' } },
    'GET /api/admin/role_templates': { status: 403, body: { error: 'no' } },
  }));
  await mountView();
  assert.equal(buttonByText(wrapper, 'Add mapping').disabled, true);
  assert.equal($$(wrapper, '#idn-oidc-role option').length, 1);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/teams': { text: 'null' }, 'GET /api/admin/role_templates': { text: 'null' } }));
  await mountView();
  assert.equal(buttonByText(wrapper, 'Add mapping').disabled, true);
  assert.equal($$(wrapper, '#idn-oidc-role option').length, 1);
});

test('an accounts answer without a body shows no accounts and never asks for statuses', async () => {
  api = mockApi(routes({ 'GET /api/admin/users': { text: 'null' } }));
  await mountView();
  assert.match(wrapper.text(), /No accounts/);
  assert.equal(api.callsTo('GET', '/api/admin/identity/users').length, 0);
});

test('an accounts page without page numbers defaults to page 1 of 1 with no pager', async () => {
  api = mockApi(routes({ 'GET /api/admin/users': { body: { users: [{ id: 1, username: 'root', is_active: true }] } } }));
  await mountView();
  assert.doesNotMatch(wrapper.text(), /Page \d+ of/);
  assert.equal(api.callsTo('GET', '/api/admin/users')[0].query.page, '1');
});

test('a refresh makes an earlier, slower accounts answer irrelevant', async () => {
  const slow = deferred();
  let calls = 0;
  api = mockApi(routes({
    'GET /api/admin/users': async () => {
      calls += 1;
      if (calls === 1) {
        await slow.promise;
        return { body: { users: [{ id: 1, username: 'stale-user', is_active: true }], page: 1, pages: 1 } };
      }
      return { body: { users: [{ id: 1, username: 'fresh-user', is_active: true }], page: 1, pages: 1 } };
    },
  }));
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.match(wrapper.text(), /fresh-user/);
  slow.release();
  await flush();
  assert.match(wrapper.text(), /fresh-user/);
  assert.doesNotMatch(wrapper.text(), /stale-user/);
});

test('a refresh while the first status lookup is still pending drops the old statuses', async () => {
  const slow = deferred();
  let calls = 0;
  api = mockApi(routes({
    'GET /api/admin/identity/users': async () => {
      calls += 1;
      if (calls === 1) {
        await slow.promise;
        return { body: [{ id: 1, mfa_enabled: true, active_sessions: 9, has_password: true }] };
      }
      return { body: [{ id: 1, mfa_enabled: false, active_sessions: 1, has_password: true }] };
    },
  }));
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  slow.release();
  await flush();
  const cells = $$(wrapper, 'tbody tr')[0].querySelectorAll('td');
  assert.equal(cells[1].textContent.trim(), 'Off');
  assert.equal(cells[3].textContent.trim(), '1');
});

test('a failed status lookup shows the error in place of the table', async () => {
  api = mockApi(routes({ 'GET /api/admin/identity/users': { status: 500, body: { error: 'status store down' } } }));
  await mountView();
  assert.match($(wrapper, 'section [role="alert"]').textContent, /status store down/);
  assert.equal($(wrapper, 'table'), null);
});
