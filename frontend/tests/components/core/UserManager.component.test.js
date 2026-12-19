import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import UserManager from '../../../src/components/UserManager.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { signIn, resetSession, byText, key, wrap, gate, held } from './_helpers.js';

const me = { id: 7, username: 'ada', is_admin: true, role: 'admin' };
const users = [
  { id: 1, username: 'root', is_admin: true, is_active: true },
  { id: 7, username: 'ada', is_admin: true, is_active: true },
  { id: 8, username: 'bob', is_admin: false, is_active: true, can_start: true, can_stop: true, can_restart: false, is_restricted_access: true, allowed_containers: 'api-*', team_id: null },
  { id: 9, username: 'carol', is_admin: false, is_active: false, can_shell: true, is_restricted_access: false, allowed_containers: '.*', team_id: null },
];
const identity = [{ id: 8, mfa_enabled: true, active_sessions: 2, locked_until: '2031-01-01T00:00:00Z' }];
const roles = [{ id: 10, name: 'Operator' }, { id: 11, name: 'Viewer' }];
const teamList = [{ id: 5, name: 'Dev' }];
const fleet = ['zeta', 'alpha', 'beta', 'api-1', 'api-2', 'db', 'cache', 'web'].map((name) => ({ id: name, name, state: 'running' }));

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  if (confirmState.open) resolveConfirm(false);
  sharedState.envShellPermission = false;
  resetSession();
});

const baseRoutes = (over = {}) => ({
  'GET /api/admin/users': { body: { users, pages: 1, total: 4 } },
  'GET /api/admin/identity/users': { body: identity },
  'GET /api/admin/role_templates': { body: roles },
  'GET /api/admin/teams': { body: teamList },
  'GET /api/containers': { body: [...fleet, { id: 'x', name: 'stopped-one', state: 'exited' }] },
  ...over,
});

async function mountManager(routes = {}, props = {}, user = me) {
  signIn(user);
  api = mockApi(baseRoutes(routes));
  wrapper = mount(UserManager, { attachTo: document.body, props: { token: 't', ...props } });
  await flush();
}
const rowOf = (name) => wrapper.findAll('tbody tr').find((r) => r.find('.user-name').exists() && r.get('.user-name').text() === name);
const toggleOf = (name) => rowOf(name).get('[role="switch"]');
const rowButton = (name, labelStart) => rowOf(name).find(`button[aria-label^="${labelStart}"]`);
const modalByTitle = (id) => document.body.querySelector(`[aria-labelledby="${id}"]`);
const editModal = () => modalByTitle('user-modal-title');
const f = (id) => wrap(document.body.querySelector(`#${id}`));
const formError = () => document.body.querySelector('.modal-card-footer .form-error')?.textContent.trim();
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });
const footerBtn = (text) => byText(document.body, '.modal-card-footer button', text);
const sent = (method, path) => api.callsTo(method, path);
const submitEdit = async () => {
  editModal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
};
const openCreate = async () => {
  wrapper.vm.openCreateModal();
  await flush();
};
const fillLocal = async (name = 'dave', password = 'longenough') => {
  await f('new-user-name').setValue(name);
  await f('new-user-password').setValue(password);
};
const click = async (domWrapper) => {
  await domWrapper.trigger('click');
  await flush();
};

test('renders staff rows with roles, 2FA, permissions, status, and lock badges', async () => {
  await mountManager();
  assert.equal(api.callsTo('GET', '/api/admin/users')[0].query.page, '1');
  assert.deepEqual(api.callsTo('GET', '/api/admin/identity/users')[0].query, { ids: '1,7,8,9' });
  assert.equal(wrapper.findAll('tbody tr').length, 4);
  assert.deepEqual(wrapper.emitted('update-count'), [[4]]);
  assert.equal(rowOf('root').find('.badge-warning').text(), 'ADMIN');
  assert.equal(rowOf('root').text().includes('ALL ACCESS'), true);
  assert.match(rowOf('bob').text(), /STAFF/);
  assert.match(rowOf('bob').text(), /START/);
  assert.match(rowOf('bob').text(), /STOP/);
  assert.ok(!rowOf('bob').text().includes('RESTART'));
  assert.ok(!rowOf('bob').text().includes('READ-ONLY'));
  assert.match(rowOf('bob').text(), /LOCKED/);
  assert.match(rowOf('bob').find('[data-label="2FA"]').text(), /On/);
  assert.match(rowOf('carol').find('[data-label="2FA"]').text(), /Off/, 'users without identity status default to 2FA off');
  assert.match(rowOf('carol').text(), /READ-ONLY/, 'shell right is hidden while shell access is disabled server-wide');
  assert.ok(!rowOf('carol').text().includes('SHELL'));
  assert.equal(toggleOf('bob').attributes('aria-checked'), 'true');
  assert.equal(toggleOf('carol').attributes('aria-checked'), 'false');
  assert.match(toggleOf('carol').text(), /Disabled/);
});

test('the shell right is shown only when shell access is enabled server-wide', async () => {
  sharedState.envShellPermission = true;
  await mountManager();
  assert.match(rowOf('carol').text(), /SHELL/);
  assert.ok(!rowOf('carol').text().includes('READ-ONLY'));
  wrapper.vm.openCreateModal();
  await flush();
  assert.ok(byText(document.body, '.right-label', 'Terminal Access'), 'create form offers Terminal Access');
});

test('action buttons: none on your own row; root cannot be edited or deleted; MFA and sessions need something to reset', async () => {
  await mountManager();
  assert.equal(rowOf('ada').findAll('button').length, 0, 'no admin actions on your own account');
  assert.equal(rowOf('root').find('button[aria-label^="Manage permissions"]').exists(), false);
  assert.equal(rowOf('root').find('button[aria-label^="Delete"]').exists(), false);
  assert.ok(rowOf('root').find('button[aria-label^="Reset password"]').exists());
  assert.equal(rowOf('bob').find('button[aria-label^="Reset 2FA"]').element.disabled, false);
  assert.equal(rowOf('bob').find('button[aria-label^="Revoke sessions"]').element.disabled, false);
  assert.equal(rowOf('carol').find('button[aria-label^="Reset 2FA"]').element.disabled, true);
  assert.equal(rowOf('carol').find('button[aria-label^="Revoke sessions"]').element.disabled, true);
  assert.match(toggleOf('ada').attributes('title'), /cannot disable your own account/);
  assert.equal(toggleOf('ada').attributes('aria-disabled'), 'true');
  assert.equal(toggleOf('root').attributes('aria-disabled'), 'true');
  assert.equal(toggleOf('bob').attributes('aria-disabled'), 'false');
});

test('shows a loading row then an empty state for no users; identity status failures degrade gracefully', async () => {
  signIn(me);
  const g = gate();
  api = mockApi(baseRoutes({ 'GET /api/admin/users': held(g, { body: { users: [], pages: 1, total: 0 } }) }));
  wrapper = mount(UserManager, { attachTo: document.body });
  await flush(1);
  assert.match(wrapper.get('[role="status"]').text(), /Loading users/);
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'true');
  g.release();
  await flush();
  assert.match(wrapper.text(), /No Staff Members/);
  assert.equal(api.callsTo('GET', '/api/admin/identity/users').length, 0, 'no status request without users');
  wrapper.unmount();
  wrapper = null;
  api.restore();

  await mountManager({ 'GET /api/admin/identity/users': { networkError: true } });
  assert.equal(wrapper.findAll('tbody tr').length, 4, 'users still listed when identity status fails');
  assert.match(rowOf('bob').find('[data-label="2FA"]').text(), /Off/);
});

test('load errors are shown with Retry: 403 message, fallback and network failure', async () => {
  await mountManager({ 'GET /api/admin/users': { status: 403, body: { error: 'Administrator access required' } } });
  assert.equal(wrapper.get('.user-error').attributes('role'), 'alert');
  assert.match(wrapper.get('.user-error').text(), /Administrator access required/);

  api.restore();
  api = mockApi(baseRoutes({ 'GET /api/admin/users': { status: 500, text: 'x' } }));
  await click(wrapper.get('.user-error button'));
  assert.match(wrapper.get('.user-error').text(), /Could not load users \(HTTP 500\)\./);

  api.restore();
  api = mockApi(baseRoutes({ 'GET /api/admin/users': { networkError: true } }));
  await click(wrapper.get('.user-error button'));
  assert.match(wrapper.get('.user-error').text(), /Could not reach the server to load users\./);

  api.restore();
  api = mockApi(baseRoutes());
  await click(wrapper.get('.user-error button'));
  assert.equal(wrapper.find('.user-error').exists(), false);
  assert.equal(wrapper.findAll('tbody tr').length, 4);
});

test('pagination moves between pages, disables at the ends and clamps when pages shrink', async () => {
  await mountManager({ 'GET /api/admin/users': (req) => ({ body: { users: req.query.page === '1' ? users : [users[2]], pages: 3, total: 41 } }) });
  const nav = () => wrapper.get('nav.user-pagination');
  assert.match(nav().text(), /Page 1 of 3 \(41 users\)/);
  const [prev, next] = nav().findAll('button');
  assert.equal(prev.element.disabled, true);
  await click(next);
  assert.equal(api.callsTo('GET', '/api/admin/users').at(-1).query.page, '2');
  assert.match(nav().text(), /Page 2 of 3/);
  assert.equal(wrapper.findAll('tbody tr').length, 1);
  assert.deepEqual(wrapper.emitted('update-count').at(-1), [41]);
  await click(nav().findAll('button')[1]);
  assert.equal(nav().findAll('button')[1].element.disabled, true, 'no next on the last page');
  await click(nav().findAll('button')[0]);
  assert.match(nav().text(), /Page 2 of 3/);

  api.restore();
  api = mockApi(baseRoutes({ 'GET /api/admin/users': (req) => ({ body: { users: req.query.page === '1' ? users : [], pages: 1, total: 4 } }) }));
  await click(wrapper.get('nav.user-pagination').findAll('button')[1]);
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/users').at(-1).query.page, '1', 'falls back to the last existing page');
  assert.equal(wrapper.find('nav.user-pagination').exists(), false, 'single page shows no pagination');
  assert.equal(wrapper.findAll('tbody tr').length, 4);
});

test('an older, slower user page never replaces a newer one', async () => {
  const g = gate();
  let n = 0;
  await mountManager({
    'GET /api/admin/users': () => {
      n += 1;
      return n === 1 ? held(g, { body: { users: [{ id: 99, username: 'stale', is_active: true }], pages: 1, total: 1 } })() : { body: { users, pages: 1, total: 4 } };
    },
    'POST /api/admin/users': { status: 201, body: {} },
  });
  await openCreate();
  await fillLocal();
  await submitEdit(); // creating a user reloads the list while the first load is still pending
  g.release();
  await flush();
  assert.equal(n, 2);
  assert.ok(!wrapper.text().includes('stale'));
  assert.equal(wrapper.findAll('tbody tr').length, 4);
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'false');
});

test('disabling an account asks first: cancel sends nothing, confirm PUTs is_active=false and updates the row', async () => {
  await mountManager({ 'PUT /api/admin/users/:id/active': { body: {} } });
  await click(toggleOf('bob'));
  assert.equal(confirmState.open, true);
  assert.equal(confirmState.title, 'Disable bob?');
  assert.equal(confirmState.variant, 'warning');
  resolveConfirm(false);
  await flush();
  assert.equal(sent('PUT', '/api/admin/users/8/active').length, 0, 'cancel => nothing sent');
  assert.equal(toggleOf('bob').attributes('aria-checked'), 'true');

  await click(toggleOf('bob'));
  resolveConfirm(true);
  await flush();
  const [put] = sent('PUT', '/api/admin/users/8/active');
  assert.deepEqual(put.body, { is_active: 'false' });
  assert.deepEqual(toast(), { title: 'Updated', message: 'User disabled', type: 'success' });
  assert.equal(toggleOf('bob').attributes('aria-checked'), 'false');
});

test('enabling needs no confirmation; Enter and Space work as keyboard activation', async () => {
  await mountManager({ 'PUT /api/admin/users/:id/active': { body: {} } });
  toggleOf('carol').element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(confirmState.open, false);
  assert.deepEqual(sent('PUT', '/api/admin/users/9/active')[0].body, { is_active: 'true' });
  assert.equal(toast().message, 'User enabled');
  assert.equal(toggleOf('carol').attributes('aria-checked'), 'true');

  toggleOf('bob').element.dispatchEvent(new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(confirmState.open, true, 'Space on an active account asks for confirmation');
});

test('root and your own account cannot be toggled by click or keyboard', async () => {
  await mountManager({ 'PUT /api/admin/users/:id/active': { body: {} } });
  for (const name of ['root', 'ada']) {
    await click(toggleOf(name));
    toggleOf(name).element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    await flush();
  }
  assert.equal(confirmState.open, false);
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 0);
});

test('a status change in flight blocks a second one, and failures are toasted', async () => {
  const g = gate();
  await mountManager({ 'PUT /api/admin/users/:id/active': held(g, { status: 403, body: { error: 'cannot change this account' } }) });
  await click(toggleOf('carol'));
  assert.ok(toggleOf('carol').classes().includes('disabled'));
  await click(toggleOf('carol'));
  g.release();
  await flush();
  assert.equal(sent('PUT', '/api/admin/users/9/active').length, 1);
  assert.deepEqual(toast(), { title: 'Error', message: 'cannot change this account', type: 'error' });
  assert.equal(toggleOf('carol').attributes('aria-checked'), 'false', 'row is unchanged after a failure');

  api.restore();
  api = mockApi(baseRoutes({ 'PUT /api/admin/users/:id/active': { status: 500, text: 'x' } }));
  await click(toggleOf('carol'));
  assert.equal(toast().message, 'Failed to change the account status');

  api.restore();
  api = mockApi(baseRoutes({ 'PUT /api/admin/users/:id/active': { networkError: true } }));
  await click(toggleOf('carol'));
  assert.equal(toast().message, 'Network error while changing the account status');
});

// ---- create ----

test('the create dialog offers local and invite modes; admins can grant admin rights and non-admins cannot', async () => {
  await mountManager();
  await openCreate();
  assert.ok(editModal());
  assert.match(editModal().textContent, /New Staff Member/);
  assert.ok(editModal().contains(document.activeElement), 'focus moves into the dialog');
  assert.equal(f('new-user-role').element.value, '10', 'defaults to the first role template');
  assert.equal(f('user-patterns').element.value, '.*');
  assert.ok(document.body.querySelector('[aria-label="Grant full admin access"]'));
  await wrap(document.body.querySelector('input[type="radio"][value="invite"]')).setValue(true);
  assert.ok(f('new-user-email'));
  assert.equal(document.body.querySelector('#new-user-name'), null);
  assert.match(editModal().textContent, /Google OAuth/);
  wrapper.unmount();
  wrapper = null;
  api.restore();
  resetSession();

  await mountManager({}, {}, { id: 20, username: 'mgr', is_admin: false });
  await openCreate();
  assert.equal(document.body.querySelector('[aria-label="Grant full admin access"]'), null, 'non-admins cannot grant admin');
});

test('granting admin hides role and team pickers and permission details', async () => {
  await mountManager();
  await openCreate();
  const sw = document.body.querySelector('[aria-label="Grant full admin access"]');
  sw.click();
  await flush();
  assert.equal(sw.getAttribute('aria-checked'), 'true');
  assert.equal(document.body.querySelector('#new-user-role'), null);
  assert.equal(document.body.querySelector('#user-team'), null);
  sw.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(sw.getAttribute('aria-checked'), 'false');
  sw.dispatchEvent(new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(sw.getAttribute('aria-checked'), 'true');
});

const invalidCreates = [
  ['missing username', async () => fillLocal('', 'longenough'), 'Username is required.'],
  ['whitespace username', async () => fillLocal('   ', 'longenough'), 'Username is required.'],
  ['too long username', async () => fillLocal('u'.repeat(101), 'longenough'), 'Username must not exceed 100 characters.'],
  ['missing password', async () => fillLocal('dave', ''), 'An initial password is required.'],
  ['short password', async () => fillLocal('dave', 'short'), 'Password must be at least 8 characters.'],
  ['long password', async () => fillLocal('dave', 'p'.repeat(129)), 'Password must not exceed 128 characters.'],
  ['no role or team', async () => { await fillLocal(); await f('new-user-role').setValue(''); }, 'Choose a role template or assign a team.'],
];
for (const [label, setup, message] of invalidCreates) {
  test(`create validation: ${label} is rejected without a request`, async () => {
    await mountManager({ 'POST /api/admin/users': { body: {} } });
    await openCreate();
    await setup();
    await submitEdit();
    assert.equal(formError(), message);
    assert.equal(sent('POST', '/api/admin/users').length, 0);
    assert.equal(footerBtn('Create Account').disabled, false);
  });
}

test('create validation for invitations: email required and must look like an address', async () => {
  await mountManager({ 'POST /api/admin/users': { body: {} } });
  await openCreate();
  await wrap(document.body.querySelector('input[type="radio"][value="invite"]')).setValue(true);
  await submitEdit();
  assert.equal(formError(), 'Enter the email address to invite.');
  await f('new-user-email').setValue('not-an-email');
  await submitEdit();
  assert.equal(formError(), 'Enter a valid email address.');
  await f('new-user-email').setValue('a@b.co');
  await submitEdit();
  assert.equal(sent('POST', '/api/admin/users').length, 1);
});

test('creating a local user posts the exact form fields once, toasts, closes and reloads page 1', async () => {
  const g = gate();
  await mountManager({ 'POST /api/admin/users': held(g, { status: 201, body: {} }) });
  await openCreate();
  await fillLocal('  dave  ', 'longenough');
  await f('user-team').setValue('');
  editModal().dispatchEvent(new Event('submit', { cancelable: true }));
  editModal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  assert.equal(footerBtn('Processing...').disabled, true);
  assert.equal(footerBtn('Cancel').disabled, true);
  key(editModal(), 'Escape');
  await flush(1);
  assert.ok(editModal(), 'cannot be dismissed while processing');
  g.release();
  await flush();
  const posts = sent('POST', '/api/admin/users');
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].body, {
    authMethod: 'local',
    username: 'dave',
    password: 'longenough',
    role_template_id: '10',
    is_restricted: 'true',
    allowed_containers: '.*',
    is_admin: 'false',
  });
  assert.deepEqual(toast(), { title: 'Success', message: 'User created successfully', type: 'success' });
  assert.equal(editModal(), null);
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 2);
});

test('a team assignment is sent with the new user and replaces the role template choice', async () => {
  await mountManager({ 'POST /api/admin/users': { body: {} } });
  await openCreate();
  await fillLocal();
  await f('user-team').setValue('5');
  assert.equal(document.body.querySelector('#new-user-role'), null, 'role picker is hidden when a team is chosen');
  assert.match(editModal().textContent, /managed by the assigned Team/);
  assert.equal(document.body.querySelector('#user-patterns'), null, 'permissions come from the team');
  await submitEdit();
  assert.equal(sent('POST', '/api/admin/users')[0].body.team_id, '5');
});

test('inviting without an email server shows the link to pass on; copying reports success and failure', async () => {
  await mountManager({ 'POST /api/admin/users': { body: { invite_url: 'https://lh.example/invite/abc' } } });
  await openCreate();
  await wrap(document.body.querySelector('input[type="radio"][value="invite"]')).setValue(true);
  await f('new-user-email').setValue(' new@corp.io ');
  await submitEdit();
  const body = sent('POST', '/api/admin/users')[0].body;
  assert.equal(body.authMethod, 'invite');
  assert.equal(body.email, 'new@corp.io');
  assert.equal('username' in body, false);
  assert.equal('password' in body, false);
  const invite = modalByTitle('user-invite-title');
  assert.ok(invite);
  assert.equal(invite.querySelector('input.invite-link').value, 'https://lh.example/invite/abc');
  assert.equal(sharedState.toast.visible, false, 'no "invitation sent" toast when nothing was emailed');

  const written = [];
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (t) => written.push(t) } });
  byText(invite, 'button', 'Copy link').element.click();
  await flush();
  assert.deepEqual(written, ['https://lh.example/invite/abc']);
  assert.deepEqual(toast(), { title: 'Copied', message: 'Invite link copied to the clipboard', type: 'success' });
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied'); } } });
  byText(invite, 'button', 'Copy link').element.click();
  await flush();
  assert.equal(toast().type, 'error');
  assert.match(toast().message, /Could not copy/);
  delete navigator.clipboard;

  byText(invite, 'button', 'Close').element.click();
  await flush();
  assert.equal(modalByTitle('user-invite-title'), null);
});

test('an invitation that was emailed only toasts', async () => {
  await mountManager({ 'POST /api/admin/users': { body: {} } });
  await openCreate();
  await wrap(document.body.querySelector('input[type="radio"][value="invite"]')).setValue(true);
  await f('new-user-email').setValue('new@corp.io');
  await submitEdit();
  assert.equal(toast().message, 'Invitation sent');
  assert.equal(modalByTitle('user-invite-title'), null);
});

test('create failures stay in the dialog with the server message: 409, 403, fallback, network', async () => {
  await mountManager({ 'POST /api/admin/users': { status: 409, body: { error: 'username already exists' } } });
  await openCreate();
  await fillLocal();
  await submitEdit();
  assert.equal(formError(), 'username already exists');
  assert.ok(editModal());
  assert.equal(footerBtn('Create Account').disabled, false);
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 1, 'no reload after a failure');

  api.restore();
  api = mockApi(baseRoutes({ 'POST /api/admin/users': { status: 403, body: { error: 'Administrator access required' } } }));
  await submitEdit();
  assert.equal(formError(), 'Administrator access required');

  api.restore();
  api = mockApi(baseRoutes({ 'POST /api/admin/users': { status: 500, text: 'x' } }));
  await submitEdit();
  assert.equal(formError(), 'Could not create user');

  api.restore();
  api = mockApi(baseRoutes({ 'POST /api/admin/users': { networkError: true } }));
  await submitEdit();
  assert.equal(formError(), 'A network error occurred. Please try again.');
});

test('Cancel, the close button and Escape discard the create dialog; a reopened form is empty', async () => {
  await mountManager();
  await openCreate();
  await fillLocal('draft', 'whatever1');
  await click(footerBtn('Cancel'));
  assert.equal(editModal(), null);
  await openCreate();
  assert.equal(f('new-user-name').element.value, '');
  await click(wrap(document.body.querySelector('.modal-card .close-btn')));
  assert.equal(editModal(), null);
  await openCreate();
  key(editModal(), 'Escape');
  await flush();
  assert.equal(editModal(), null);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});

// ---- permissions / patterns ----

test('the permissions dialog is prefilled from the user and saves flags, restriction and pattern', async () => {
  await mountManager({ 'PUT /api/admin/users/:id/permissions': { body: {} } });
  await click(rowButton('bob', 'Manage permissions'));
  assert.match(editModal().textContent, /Edit Permissions/);
  assert.match(editModal().textContent, /Updating access for bob/);
  assert.equal(f('user-patterns').element.value, 'api-*');
  assert.equal(byText(document.body, 'label.right-card', 'Start Container').element.querySelector('input').checked, true);
  assert.equal(byText(document.body, 'label.right-card', 'Restart Container').element.querySelector('input').checked, false);
  assert.equal(api.callsTo('GET', '/api/containers').length, 1, 'restricted users load the fleet for autocomplete');

  await wrap(byText(document.body, 'label.right-card', 'Restart Container').element.querySelector('input')).setValue(true);
  await f('user-patterns').setValue('  api-*, db  ');
  await submitEdit();
  const [put] = sent('PUT', '/api/admin/users/8/permissions');
  assert.deepEqual(put.body, {
    can_start: 'true', can_stop: 'true', can_restart: 'true', can_delete: 'false',
    can_view_system_health: 'false', can_run_scans: 'false',
    can_create_deployments: 'false', can_edit_deployments: 'false', can_delete_deployments: 'false',
    is_restricted_access: 'true', allowed_containers: 'api-*, db', team_id: 'null',
  });
  assert.deepEqual(toast(), { title: 'Success', message: 'Permissions updated', type: 'success' });
  assert.equal(editModal(), null);
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 2);
});

test('assigning a team forces every individual right off; edits are not applied to the table until saved', async () => {
  await mountManager({ 'PUT /api/admin/users/:id/permissions': { body: {} } });
  await click(rowButton('bob', 'Manage permissions'));
  await f('user-team').setValue('5');
  await wrap(document.body.querySelector('#user-team')).trigger('change');
  await click(footerBtn('Cancel'));
  assert.equal(sent('PUT', '/api/admin/users/8/permissions').length, 0);
  assert.match(rowOf('bob').text(), /START/, 'cancelled edits never reach the table');

  await click(rowButton('bob', 'Manage permissions'));
  await f('user-team').setValue('5');
  await submitEdit();
  const [put] = sent('PUT', '/api/admin/users/8/permissions');
  assert.equal(put.body.team_id, '5');
  for (const field of ['can_start', 'can_stop', 'can_restart', 'can_delete']) assert.equal(put.body[field], 'false', field);
});

test('full visibility sends is_restricted_access=false and a blank pattern falls back to match-all', async () => {
  await mountManager({ 'PUT /api/admin/users/:id/permissions': { body: {} } });
  await click(rowButton('bob', 'Manage permissions'));
  await f('user-patterns').setValue('   ');
  const fullVisibility = byText(document.body, '.access-choice', 'Full Visibility');
  await click(fullVisibility);
  assert.equal(fullVisibility.attributes('aria-pressed'), 'true');
  assert.equal(document.body.querySelector('#user-patterns'), null, 'the pattern box hides for full visibility');
  await submitEdit();
  const [put] = sent('PUT', '/api/admin/users/8/permissions');
  assert.equal(put.body.is_restricted_access, 'false');
  assert.equal(put.body.allowed_containers, '.*');
});

test('permission save failures are shown in the dialog: 403, fallback and network; double submit sends once', async () => {
  const g = gate();
  await mountManager({ 'PUT /api/admin/users/:id/permissions': held(g, { status: 403, body: { error: 'cannot edit this user' } }) });
  await click(rowButton('bob', 'Manage permissions'));
  editModal().dispatchEvent(new Event('submit', { cancelable: true }));
  editModal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  assert.equal(footerBtn('Processing...').disabled, true);
  g.release();
  await flush();
  assert.equal(sent('PUT', '/api/admin/users/8/permissions').length, 1);
  assert.equal(formError(), 'cannot edit this user');
  assert.ok(editModal());

  api.restore();
  api = mockApi(baseRoutes({ 'PUT /api/admin/users/:id/permissions': { status: 500, text: 'x' } }));
  await submitEdit();
  assert.equal(formError(), 'Failed to update permissions');

  api.restore();
  api = mockApi(baseRoutes({ 'PUT /api/admin/users/:id/permissions': { networkError: true } }));
  await submitEdit();
  assert.equal(formError(), 'Network error. Please try again.');
});

test('pattern autocomplete suggests running containers, applies a pick, and never offers ones already listed', async () => {
  await mountManager();
  await click(rowButton('bob', 'Manage permissions'));
  const input = f('user-patterns');
  input.element.dispatchEvent(new Event('focus'));
  await flush();
  await input.setValue('al');
  await flush();
  const suggestions = () => [...document.body.querySelectorAll('.pattern-suggestion-btn')].map((b) => b.textContent.trim());
  assert.deepEqual(suggestions(), ['alpha'], 'filtered by the last typed segment, running containers only');
  document.body.querySelector('.pattern-suggestion-btn').dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true }));
  await flush();
  assert.equal(input.element.value, 'alpha', 'the in-progress segment is replaced');

  await input.setValue('alpha, ');
  await flush();
  assert.ok(!suggestions().includes('alpha'), 'already-selected names are not suggested');
  assert.ok(suggestions().length <= 8);
  assert.ok(!suggestions().includes('stopped-one'));
});

test('the running-fleet panel lists containers, collapses long lists, and chips append names without duplicates', async () => {
  await mountManager();
  await click(rowButton('bob', 'Manage permissions'));
  const chips = () => [...document.body.querySelectorAll('.pattern-fleet-chip')].map((b) => b.textContent.trim());
  assert.equal(chips().length, 8);
  assert.equal(chips()[0], 'alpha', 'sorted alphabetically');
  assert.match(document.body.querySelector('.pattern-fleet-count').textContent, /8 available/);
  assert.equal(document.body.querySelector('.pattern-fleet-chips').style.display, 'none', 'long lists start collapsed');
  assert.match(document.body.querySelector('.pattern-fleet-hint').textContent, /Type in the field/);
  await click(byText(document.body, '.pattern-fleet-toggle', 'Browse all'));
  assert.notEqual(document.body.querySelector('.pattern-fleet-chips').style.display, 'none');
  assert.ok(byText(document.body, '.pattern-fleet-toggle', 'Hide list'));

  byText(document.body, '.pattern-fleet-chip', 'db').element.click();
  await flush();
  assert.equal(f('user-patterns').element.value, 'api-*, db');
  assert.ok(!chips().includes('db'), 'picked names leave the list');
  assert.match(document.body.querySelector('.pattern-fleet-count').textContent, /7 available/);
});

test('with no running containers the fleet panel explains it, and a failed lookup does not block editing', async () => {
  await mountManager({ 'GET /api/containers': { body: [{ id: 'x', name: 'stopped-one', state: 'exited' }] } });
  await click(rowButton('bob', 'Manage permissions'));
  assert.match(document.body.textContent, /No running containers on this host right now/);
  await click(footerBtn('Cancel'));

  api.restore();
  api = mockApi(baseRoutes({ 'GET /api/containers': { networkError: true } }));
  await click(rowButton('bob', 'Manage permissions'));
  assert.ok(f('user-patterns'), 'the pattern can still be typed by hand');
});

test('Tab is trapped inside the edit dialog and Escape closes it', async () => {
  await mountManager();
  await click(rowButton('bob', 'Manage permissions'));
  const focusables = [...editModal().querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled])')];
  const last = focusables.at(-1);
  last.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, focusables[0]);
  key(editModal(), 'Escape');
  await flush();
  assert.equal(editModal(), null);
});

// ---- reset password ----

test('reset password validates length, PUTs the new password once, toasts and closes', async () => {
  const g = gate();
  await mountManager({ 'PUT /api/admin/users/:id/password': held(g, { body: {} }) });
  await click(rowButton('bob', 'Reset password'));
  const dialog = () => modalByTitle('user-reset-title');
  assert.match(dialog().textContent, /bob/);
  assert.match(dialog().textContent, /revokes all active sessions/);
  const pw = () => wrap(dialog().querySelector('input[type="password"]'));
  const submit = async () => { dialog().dispatchEvent(new Event('submit', { cancelable: true })); await flush(); };
  const err = () => dialog().querySelector('.form-error')?.textContent.trim();

  await submit();
  assert.equal(err(), 'Password must be at least 8 characters.');
  assert.equal(pw().attributes('aria-invalid'), 'true');
  await pw().setValue('short');
  assert.equal(err(), undefined, 'typing clears the error');
  await submit();
  assert.equal(err(), 'Password must be at least 8 characters.');
  await pw().setValue('p'.repeat(129));
  await submit();
  assert.equal(err(), 'Password must not exceed 128 characters.');
  assert.equal(sent('PUT', '/api/admin/users/8/password').length, 0);

  await pw().setValue('a-new-secret-1');
  dialog().dispatchEvent(new Event('submit', { cancelable: true }));
  dialog().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  assert.equal(byText(dialog(), 'button', 'Updating...').disabled, true);
  assert.equal(pw().element.disabled, true);
  g.release();
  await flush();
  const puts = sent('PUT', '/api/admin/users/8/password');
  assert.equal(puts.length, 1);
  assert.deepEqual(puts[0].body, { password: 'a-new-secret-1' });
  assert.deepEqual(toast(), { title: 'Success', message: 'Password reset successfully', type: 'success' });
  assert.equal(dialog(), null);
});

test('reset password failures are shown inline: 403, fallback, network; Cancel and Escape send nothing', async () => {
  await mountManager({ 'PUT /api/admin/users/:id/password': { status: 403, body: { error: 'cannot reset this account' } } });
  await click(rowButton('bob', 'Reset password'));
  const dialog = () => modalByTitle('user-reset-title');
  const err = () => dialog().querySelector('.form-error')?.textContent.trim();
  await wrap(dialog().querySelector('input')).setValue('a-new-secret-1');
  dialog().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
  assert.equal(err(), 'cannot reset this account');
  assert.ok(dialog());

  api.restore();
  api = mockApi(baseRoutes({ 'PUT /api/admin/users/:id/password': { status: 500, text: 'x' } }));
  dialog().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
  assert.equal(err(), 'Failed to reset password');

  api.restore();
  api = mockApi(baseRoutes({ 'PUT /api/admin/users/:id/password': { networkError: true } }));
  dialog().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
  assert.equal(err(), 'Network error. Please try again.');

  await click(byText(dialog(), 'button', 'Cancel'));
  assert.equal(dialog(), null);
  await click(rowButton('bob', 'Reset password'));
  assert.equal(dialog().querySelector('input').value, '', 'the previous draft is gone');
  key(dialog(), 'Escape');
  await flush();
  assert.equal(dialog(), null);
  assert.equal(api.callsTo('PUT', '/api/admin/users/8/password').length, 1, 'only the earlier explicit submit was sent');
});

// ---- reset 2FA / revoke sessions / delete ----

test('Reset 2FA asks first, POSTs once, toasts and reloads; cancel and backdrop send nothing', async () => {
  const g = gate();
  await mountManager({ 'POST /api/admin/users/:id/mfa/reset': held(g, { body: {} }) });
  await click(rowButton('bob', 'Reset 2FA'));
  const dialog = () => modalByTitle('user-mfa-title');
  assert.equal(dialog().getAttribute('role'), 'alertdialog');
  assert.match(dialog().textContent, /bob/);
  assert.equal(document.activeElement, byText(dialog(), 'button', 'Cancel').element, 'Cancel is focused by default');
  await click(byText(dialog(), 'button', 'Cancel'));
  assert.equal(dialog(), null);
  await click(rowButton('bob', 'Reset 2FA'));
  dialog().parentElement.click();
  await flush();
  assert.equal(dialog(), null);
  assert.equal(sent('POST', '/api/admin/users/8/mfa/reset').length, 0, 'cancel => nothing sent');

  await click(rowButton('bob', 'Reset 2FA'));
  const confirm = byText(dialog(), 'button', 'Reset 2FA');
  confirm.element.click();
  confirm.element.click();
  await flush(1);
  assert.equal(byText(dialog(), 'button', 'Resetting...').disabled, true);
  g.release();
  await flush();
  assert.equal(sent('POST', '/api/admin/users/8/mfa/reset').length, 1);
  assert.deepEqual(toast(), { title: '2FA Reset', message: 'Two-factor authentication reset for bob', type: 'success' });
  assert.equal(dialog(), null);
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 2);
});

test('Reset 2FA failures are toasted and keep the dialog: 403, fallback, network', async () => {
  await mountManager({ 'POST /api/admin/users/:id/mfa/reset': { status: 403, body: { error: 'not allowed' } } });
  await click(rowButton('bob', 'Reset 2FA'));
  const dialog = () => modalByTitle('user-mfa-title');
  byText(dialog(), 'button', 'Reset 2FA').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'not allowed', type: 'error' });
  assert.ok(dialog());

  api.restore();
  api = mockApi(baseRoutes({ 'POST /api/admin/users/:id/mfa/reset': { status: 500, text: 'x' } }));
  byText(dialog(), 'button', 'Reset 2FA').element.click();
  await flush();
  assert.equal(toast().message, 'Failed to reset 2FA');

  api.restore();
  api = mockApi(baseRoutes({ 'POST /api/admin/users/:id/mfa/reset': { networkError: true } }));
  byText(dialog(), 'button', 'Reset 2FA').element.click();
  await flush();
  assert.equal(toast().message, 'Network error');
  assert.equal(byText(dialog(), 'button', 'Reset 2FA').disabled, false);
});

test('Revoke sessions shows the count, optionally includes tokens, and sends the right DELETE', async () => {
  await mountManager({ 'DELETE /api/admin/users/:id/sessions': { body: {} } });
  await click(rowButton('bob', 'Revoke sessions'));
  const dialog = () => modalByTitle('user-revoke-title');
  assert.match(dialog().textContent, /bob\s*out of all 2 active session/);
  await click(byText(dialog(), 'button', 'Cancel'));
  assert.equal(sent('DELETE', '/api/admin/users/8/sessions').length, 0);

  await click(rowButton('bob', 'Revoke sessions'));
  byText(dialog(), 'button', 'Revoke Sessions').element.click();
  await flush();
  assert.deepEqual(sent('DELETE', '/api/admin/users/8/sessions')[0].query, {});
  assert.deepEqual(toast(), { title: 'Sessions Revoked', message: 'bob was signed out everywhere', type: 'success' });
  assert.equal(dialog(), null);

  await click(rowButton('bob', 'Revoke sessions'));
  assert.equal(dialog().querySelector('input[type="checkbox"]').checked, false, 'token revocation is opt-in and reset every time');
  await wrap(dialog().querySelector('input[type="checkbox"]')).setValue(true);
  byText(dialog(), 'button', 'Revoke Sessions').element.click();
  await flush();
  assert.deepEqual(sent('DELETE', '/api/admin/users/8/sessions')[1].query, { include_tokens: 'true' });
});

test('Revoke sessions failures are toasted: 403, fallback and network', async () => {
  await mountManager({ 'DELETE /api/admin/users/:id/sessions': { status: 403, body: { error: 'no' } } });
  await click(rowButton('bob', 'Revoke sessions'));
  const dialog = () => modalByTitle('user-revoke-title');
  byText(dialog(), 'button', 'Revoke Sessions').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'no', type: 'error' });
  api.restore();
  api = mockApi(baseRoutes({ 'DELETE /api/admin/users/:id/sessions': { status: 500, text: 'x' } }));
  byText(dialog(), 'button', 'Revoke Sessions').element.click();
  await flush();
  assert.equal(toast().message, 'Failed to revoke sessions');
  api.restore();
  api = mockApi(baseRoutes({ 'DELETE /api/admin/users/:id/sessions': { networkError: true } }));
  byText(dialog(), 'button', 'Revoke Sessions').element.click();
  await flush();
  assert.equal(toast().message, 'Network error');
  assert.ok(dialog());
});

test('deleting a user asks first: Keep User, backdrop and Escape send nothing; Yes, Delete sends one DELETE', async () => {
  const g = gate();
  await mountManager({ 'DELETE /api/admin/users/:id': held(g, { status: 204 }) });
  const dialog = () => modalByTitle('user-delete-title');
  await click(rowButton('bob', 'Delete'));
  assert.match(dialog().textContent, /Permanently remove\s*bob/);
  assert.equal(document.activeElement, byText(dialog(), 'button', 'Keep User').element);
  await click(byText(dialog(), 'button', 'Keep User'));
  assert.equal(dialog(), null);
  await click(rowButton('bob', 'Delete'));
  dialog().parentElement.click();
  await flush();
  assert.equal(dialog(), null);
  await click(rowButton('bob', 'Delete'));
  key(dialog(), 'Escape');
  await flush();
  assert.equal(dialog(), null);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0, 'nothing is deleted without confirming');

  await click(rowButton('carol', 'Delete'));
  const yes = byText(dialog(), 'button', 'Yes, Delete');
  yes.element.click();
  yes.element.click();
  await flush(1);
  assert.equal(byText(dialog(), 'button', 'Deleting...').disabled, true);
  assert.equal(byText(dialog(), 'button', 'Keep User').disabled, true);
  g.release();
  await flush();
  assert.equal(sent('DELETE', '/api/admin/users/9').length, 1);
  assert.deepEqual(toast(), { title: 'Deleted', message: 'User account removed', type: 'success' });
  assert.equal(dialog(), null);
  assert.equal(api.callsTo('GET', '/api/admin/users').length, 2);
});

test('delete failures are toasted and keep the dialog open: 403, fallback and network', async () => {
  await mountManager({ 'DELETE /api/admin/users/:id': { status: 403, body: { error: 'cannot delete the last admin' } } });
  await click(rowButton('bob', 'Delete'));
  const dialog = () => modalByTitle('user-delete-title');
  byText(dialog(), 'button', 'Yes, Delete').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'cannot delete the last admin', type: 'error' });
  assert.ok(dialog());

  api.restore();
  api = mockApi(baseRoutes({ 'DELETE /api/admin/users/:id': { status: 500, text: 'x' } }));
  byText(dialog(), 'button', 'Yes, Delete').element.click();
  await flush();
  assert.equal(toast().message, 'Failed to delete the user');

  api.restore();
  api = mockApi(baseRoutes({ 'DELETE /api/admin/users/:id': { networkError: true } }));
  byText(dialog(), 'button', 'Yes, Delete').element.click();
  await flush();
  assert.equal(toast().message, 'Network error while deleting the user');
  assert.equal(byText(dialog(), 'button', 'Yes, Delete').disabled, false);
});

test('user ids are URL-encoded in action paths', async () => {
  await mountManager({
    'GET /api/admin/users': { body: { users: [{ id: 'a/b', username: 'odd', is_active: true }], pages: 1, total: 1 } },
    'DELETE /api/admin/users/*': { status: 204 },
  });
  await click(rowButton('odd', 'Delete'));
  byText(modalByTitle('user-delete-title'), 'button', 'Yes, Delete').element.click();
  await flush();
  assert.equal(api.calls.find((c) => c.method === 'DELETE').path, '/api/admin/users/a%2Fb');
});

test('embedded is reflected on the table, and late responses after unmount are ignored', async () => {
  await mountManager({}, { embedded: true });
  assert.ok(wrapper.get('.premium-table-container').classes().includes('embedded'));
  wrapper.unmount();
  wrapper = null;
  api.restore();

  signIn(me);
  const g = gate();
  api = mockApi(baseRoutes({ 'GET /api/admin/users': held(g, { body: { users, pages: 1, total: 4 } }) }));
  wrapper = mount(UserManager, { attachTo: document.body });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});
