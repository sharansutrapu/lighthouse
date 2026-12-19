import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { secureStorage } from '../../../src/utils/storage.js';
import {
  resetSession, signIn, mountView, text, findButton, bodyButton, gate, dialogEl, setEl, submitEl, pressKey, importView, ADMIN, VIEWER,
} from './_helpers.js';

const Admin = await importView('views/Admin.vue');

const opened = { users: 0, teams: 0, alerts: 0 };
const makeManager = (name, key, countEvent, count) =>
  defineComponent({
    name,
    props: ['token', 'embedded'],
    emits: ['update-count'],
    setup(props, { emit, expose }) {
      expose({ openCreateModal: () => { opened[key] += 1; } });
      return () =>
        h('div', { class: `manager-stub ${key}`, 'data-token': String(props.token || '') }, [
          h('button', { class: `emit-${key}`, onClick: () => emit('update-count', count) }, 'emit'),
        ]);
    },
  });
const stubs = {
  UserManager: makeManager('UserManager', 'users', 'update-count', 7),
  TeamManager: makeManager('TeamManager', 'teams', 'update-count', 3),
  AuditManager: makeManager('AuditManager', 'audit', 'update-count', 42),
  AlertsManager: makeManager('AlertsManager', 'alerts', 'update-count', 5),
};

const settingsBody = () => ({
  metrics_retention_days: 60,
  smtp_host: 'smtp.example.com',
  smtp_port: 2525,
  smtp_user: 'mailer',
  smtp_pass: '********',
  slack_webhook_url: 'https://hooks.example/x',
  backup_enabled: false,
  archival_enabled: false,
  google_client_id: 'cid',
  google_client_secret: '********',
});

let api;
let wrapper;
let router;

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  sharedState.themePreference = 'auto';
  opened.users = opened.teams = opened.alerts = 0;
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

const routes = (extra = {}) => ({
  'GET /api/admin/settings': { body: settingsBody() },
  'GET /api/admin/alerts/rules': { body: [{ id: 1 }, { id: 2 }, { id: 3 }] },
  'GET /api/admin/alerts/history': { body: Array.from({ length: 11 }, (_, i) => ({ id: i })) },
  'PUT /api/admin/settings': { body: {} },
  ...extra,
});
async function open(extra = {}, options = {}) {
  api = mockApi(routes(extra));
  ({ wrapper, router } = await mountView(Admin, { path: '/admin', global: { stubs }, ...options }));
}
const toast = () => ({ ...sharedState.toast });
const metric = (label) => wrapper.findAll('.page-metric-card').find((c) => c.find('.stat-label').text() === label).find('.stat-value').text();
const tab = (label) => wrapper.findAll('.admin-tab').find((t) => t.text() === label);
const settingsCard = (title) => wrapper.findAll('.settings-card').find((c) => c.find('h3').text() === title);
const visible = (cls) => {
  const panel = wrapper.find(`.manager-stub.${cls}`).element.parentElement;
  return panel.style.display !== 'none';
};
const openSettings = async () => {
  await tab('Settings').trigger('click');
};
const openModal = async (title) => {
  await openSettings();
  await settingsCard(title).trigger('click');
  await flush(2);
};
const modalButton = (label) => [...dialogEl().querySelectorAll('button')].find((b) => b.textContent.trim() === label);
const puts = () => api.callsTo('PUT', '/api/admin/settings');
const tick = async (n = 6) => {
  for (let i = 0; i < n; i += 1) await new Promise((r) => setImmediate(r));
};

test('renders the hero, tabs and the audit panel by default', async () => {
  await open();
  assert.match(text(wrapper), /Control Center/);
  assert.deepEqual(wrapper.findAll('.admin-tab').map((t) => t.text()), ['Audit Log', 'Teams', 'Users', 'Alerts', 'Settings']);
  assert.ok(tab('Audit Log').classes().includes('active'));
  assert.equal(visible('audit'), true);
  assert.equal(visible('users'), false);
  assert.equal(visible('teams'), false);
  assert.equal(wrapper.find('.manager-stub.audit').attributes('data-token'), secureStorage.getItem('token'));
  assert.equal(wrapper.find('.page-hero-actions button').exists(), false, 'no context action on the audit tab');
});

test('metric cards show counts reported by the managers and loaded counts', async () => {
  await open();
  assert.equal(metric('Status'), 'Online');
  assert.equal(metric('Accounts'), '0');
  assert.equal(metric('Teams'), '0');
  assert.equal(metric('Audit events'), '—');
  assert.equal(metric('Alerts'), '3');
  assert.equal(metric('Triggered'), '11');
  assert.equal(metric('Retention'), '60 Days');
  await wrapper.find('.emit-users').trigger('click');
  await wrapper.find('.emit-teams').trigger('click');
  await wrapper.find('.emit-audit').trigger('click');
  assert.equal(metric('Accounts'), '7');
  assert.equal(metric('Teams'), '3');
  assert.equal(metric('Audit events'), '42');
  assert.deepEqual(api.callsTo('GET', '/api/admin/alerts/history')[0].query, { limit: '200' });
});

test('failed metric loads leave placeholders, retention defaults to 30 days', async () => {
  await open({ 'GET /api/admin/alerts/rules': { status: 500, body: {} }, 'GET /api/admin/alerts/history': { networkError: true }, 'GET /api/admin/settings': { status: 500, body: { error: 'settings db offline' } } });
  assert.equal(metric('Alerts'), '—');
  assert.equal(metric('Triggered'), '0');
  assert.equal(metric('Retention'), '30 Days');
  assert.equal(toast().message, 'settings db offline');
  assert.equal(toast().type, 'error');
});

test('non-array rule and history responses are counted as zero', async () => {
  await open({ 'GET /api/admin/alerts/rules': { body: {} }, 'GET /api/admin/alerts/history': { body: null } });
  assert.equal(metric('Alerts'), '0');
  assert.equal(metric('Triggered'), '0');
});

test('tabs switch panels and the hero action follows the section', async () => {
  await open();
  await tab('Users').trigger('click');
  assert.equal(visible('users'), true);
  assert.equal(visible('audit'), false);
  await findButton(wrapper, 'Add user').trigger('click');
  assert.equal(opened.users, 1);

  await tab('Teams').trigger('click');
  assert.equal(findButton(wrapper, 'Add user'), undefined);
  await findButton(wrapper, 'Add Team').trigger('click');
  assert.equal(opened.teams, 1);

  await tab('Alerts').trigger('click');
  await findButton(wrapper, 'New Alert Rule').trigger('click');
  assert.equal(opened.alerts, 1);
  assert.ok(tab('Alerts').classes().includes('active'));
});

test('the Alerts metric card opens the alerts section', async () => {
  await open();
  await wrapper.findAll('.page-metric-card').find((c) => c.find('.stat-label').text() === 'Alerts').trigger('click');
  assert.equal(visible('alerts'), true);
});

test('non-admins get no Alerts/Settings tabs and an access-denied notice for alerts', async () => {
  signIn(VIEWER);
  await open();
  assert.deepEqual(wrapper.findAll('.admin-tab').map((t) => t.text()), ['Audit Log', 'Teams', 'Users']);
  await wrapper.findAll('.page-metric-card').find((c) => c.find('.stat-label').text() === 'Alerts').trigger('click');
  assert.match(text(wrapper), /Admin access required/);
  assert.match(text(wrapper), /Only administrators can view or modify alert rules/);
  assert.equal(wrapper.find('.manager-stub.alerts').exists(), false, 'the alerts manager is never rendered');
  assert.equal(findButton(wrapper, 'New Alert Rule'), undefined);
});

test('a non-boolean admin flag is not treated as admin', async () => {
  sharedState.currentUser = { id: 3, is_admin: 'yes' };
  await open();
  assert.equal(tab('Settings'), undefined);
});

test('settings cards open on click and on Enter, listing every section', async () => {
  await open();
  await openSettings();
  assert.deepEqual(wrapper.findAll('.settings-card h3').map((h3) => h3.text()), [
    'Data Retention Policy', 'Email Delivery (SMTP)', 'Alert Destinations', 'Automated Backups', 'Long-Term Archival',
    'Single Sign-On (OAuth)', 'Profile', 'Security', 'Scans', 'Appearance',
  ]);
  await settingsCard('Profile').trigger('keydown', { key: 'Enter' });
  assert.ok(dialogEl());
  assert.equal(dialogEl().getAttribute('aria-label'), 'Profile Info');
  assert.match(dialogEl().textContent, /root/);
  assert.match(dialogEl().textContent, /Administrator/);
  bodyButton('Done').click();
  await flush();
  assert.equal(dialogEl(), null);
});

test('retention: edits are saved with a numeric payload and the modal closes', async () => {
  await open();
  await openModal('Data Retention Policy');
  assert.equal(dialogEl().querySelector('select').value, '60');
  setEl(dialogEl().querySelector('select'), '90');
  await flush();
  modalButton('Save Settings').click();
  await flush();
  const [put] = puts();
  assert.equal(put.headers['content-type'], 'application/json');
  assert.equal(put.json.metrics_retention_days, 90);
  assert.equal(put.json.smtp_port, 2525);
  assert.equal(put.json.smtp_pass, '********', 'untouched masked secrets are sent back unchanged');
  assert.equal(toast().title, 'Settings saved');
  assert.equal(dialogEl(), null);
  assert.equal(metric('Retention'), '90 Days');
});

test('SMTP: the port is coerced to a number and secrets can be replaced', async () => {
  await open();
  await openModal('Email Delivery (SMTP)');
  const inputs = dialogEl().querySelectorAll('input');
  setEl(inputs[0], 'smtp.new.example');
  setEl(inputs[1], '465');
  setEl(inputs[3], 'new-secret');
  await flush();
  modalButton('Save Settings').click();
  await flush();
  const body = puts()[0].json;
  assert.equal(body.smtp_host, 'smtp.new.example');
  assert.strictEqual(body.smtp_port, 465);
  assert.equal(body.smtp_pass, 'new-secret');

  await openModal('Email Delivery (SMTP)');
  setEl(dialogEl().querySelectorAll('input')[1], 'not-a-number');
  await flush();
  modalButton('Save Settings').click();
  await flush();
  assert.strictEqual(puts()[1].json.smtp_port, 0, 'an unparsable port is sent as 0, never as text');
});

test('destinations and SSO modals edit their fields', async () => {
  await open();
  await openModal('Alert Destinations');
  setEl(dialogEl().querySelector('input[type="email"]'), 'ops@example.com');
  setEl(dialogEl().querySelectorAll('input[type="text"]')[0], 'https://hooks.slack.com/services/abc');
  await flush();
  modalButton('Save Settings').click();
  await flush();
  assert.equal(puts()[0].json.alerts_email_address, 'ops@example.com');
  assert.equal(puts()[0].json.slack_webhook_url, 'https://hooks.slack.com/services/abc');

  await openModal('Single Sign-On (OAuth)');
  assert.equal(dialogEl().querySelector('input[type="text"]').value, 'cid');
  setEl(dialogEl().querySelector('input[type="text"]'), 'client-2');
  await flush();
  modalButton('Save Settings').click();
  await flush();
  assert.equal(puts()[1].json.google_client_id, 'client-2');
});

test('Cancel, the close button, Escape and the backdrop discard edits and reload the settings', async () => {
  await open();
  const settingsGets = () => api.callsTo('GET', '/api/admin/settings').length;
  assert.equal(settingsGets(), 1);
  for (const dismiss of [() => modalButton('Cancel').click(), () => dialogEl().querySelector('.modal-close').click(), () => pressKey('Escape'), () => document.body.querySelector('.modal-overlay').click()]) {
    await openModal('Email Delivery (SMTP)');
    setEl(dialogEl().querySelectorAll('input')[0], 'edited.example');
    await flush();
    dismiss();
    await flush();
    assert.equal(dialogEl(), null);
  }
  assert.equal(puts().length, 0);
  assert.equal(settingsGets(), 5, 'each discard reloads the saved values');
  await openModal('Email Delivery (SMTP)');
  assert.equal(dialogEl().querySelectorAll('input')[0].value, 'smtp.example.com');
});

test('saving before settings finished loading is refused without sending anything', async () => {
  await open({ 'GET /api/admin/settings': { status: 500, body: { error: 'nope' } } });
  await openModal('Data Retention Policy');
  modalButton('Save Settings').click();
  await flush();
  assert.equal(puts().length, 0);
  assert.match(toast().message, /Settings have not loaded yet/);
  assert.ok(dialogEl(), 'the modal stays open');
});

test('save failures (400, 403, network) are toasted and keep the modal open', async () => {
  await open({ 'PUT /api/admin/settings': { status: 400, body: { error: 'smtp_port must be between 1 and 65535' } } });
  await openModal('Email Delivery (SMTP)');
  modalButton('Save Settings').click();
  await flush();
  assert.equal(toast().message, 'smtp_port must be between 1 and 65535');
  assert.ok(dialogEl());

  api.restore();
  api = mockApi(routes({ 'PUT /api/admin/settings': { status: 403, body: { error: 'Admin only' } } }));
  modalButton('Save Settings').click();
  await flush();
  assert.equal(toast().message, 'Admin only');

  api.restore();
  api = mockApi(routes({ 'PUT /api/admin/settings': { networkError: true } }));
  modalButton('Save Settings').click();
  await flush();
  assert.match(toast().message, /server could not be reached/);
});

test('saving is guarded against double clicks and the modal cannot be closed meanwhile', async () => {
  const g = gate();
  await open({ 'PUT /api/admin/settings': () => g.hold({ body: {} }) });
  await openModal('Data Retention Policy');
  const save = modalButton('Save Settings');
  save.click();
  save.click();
  await flush(2);
  assert.equal(puts().length, 1);
  assert.match(modalButton('Saving...').textContent, /Saving\.\.\./);
  assert.equal(modalButton('Saving...').disabled, true);
  pressKey('Escape');
  document.body.querySelector('.modal-overlay').click();
  await flush();
  assert.ok(dialogEl());
  g.release();
  await flush();
  assert.equal(dialogEl(), null);
});

test('backup: provider fields appear when enabled and Test saves before testing', async () => {
  await open({ 'POST /api/admin/settings/backup/test': { body: {} } });
  await openModal('Automated Backups');
  assert.equal(modalButton('Test'), undefined, 'no Test button while backups are disabled');
  assert.equal(dialogEl().querySelector('select'), null);
  setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
  await flush();
  assert.ok(dialogEl().querySelector('select'));
  assert.match(dialogEl().textContent, /Secret Key/);
  setEl(dialogEl().querySelector('select'), 'gcs');
  await flush();
  assert.match(dialogEl().textContent, /Service Account Key \(JSON\)/);
  assert.doesNotMatch(dialogEl().textContent, /Secret Key/);
  setEl(dialogEl().querySelector('select'), 'azure');
  await flush();
  assert.match(dialogEl().textContent, /Account Key/);

  modalButton('Test').click();
  await flush();
  assert.equal(puts().length, 1, 'settings are saved first');
  assert.equal(puts()[0].json.backup_enabled, true);
  assert.equal(puts()[0].json.backup_provider, 'azure');
  assert.equal(api.callsTo('POST', '/api/admin/settings/backup/test').length, 1);
  assert.equal(toast().message, 'Backup uploaded successfully!');
});

test('backup Test does not run when saving fails; test failures are reported; Test cannot be doubled', async () => {
  await open({ 'PUT /api/admin/settings': { status: 400, body: { error: 'bucket is required' } }, 'POST /api/admin/settings/backup/test': { body: {} } });
  await openModal('Automated Backups');
  setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
  await flush();
  modalButton('Test').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/settings/backup/test').length, 0);
  assert.equal(toast().message, 'bucket is required');

  api.restore();
  const g = gate();
  api = mockApi(routes({ 'POST /api/admin/settings/backup/test': () => g.hold({ status: 502, body: { error: 'access denied by bucket' } }) }));
  const test1 = modalButton('Test');
  test1.click();
  await tick();
  test1.click();
  await tick();
  assert.equal(api.callsTo('POST', '/api/admin/settings/backup/test').length, 1);
  assert.equal(modalButton('Testing...').disabled, true);
  assert.equal(modalButton('Save Settings').disabled, true);
  g.release();
  await tick();
  assert.equal(toast().message, 'access denied by bucket');

  api.restore();
  api = mockApi(routes({ 'POST /api/admin/settings/backup/test': { networkError: true } }));
  modalButton('Test').click();
  await tick(10);
  assert.equal(toast().message, 'Failed to trigger backup');
});

test('archival: toggles reveal options; Test saves then triggers the archival job', async () => {
  await open({ 'POST /api/admin/settings/archival/test': { body: {} } });
  await openModal('Long-Term Archival');
  assert.equal(modalButton('Test'), undefined);
  setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
  await flush();
  assert.match(dialogEl().textContent, /Archive Metrics/);
  assert.match(dialogEl().textContent, /Archive Logs/);
  setEl(dialogEl().querySelectorAll('input[type="checkbox"]')[1], true);
  setEl(dialogEl().querySelector('select'), 'gcs');
  await flush();
  modalButton('Test').click();
  await tick(10);
  assert.equal(puts()[0].json.archive_metrics, true);
  assert.equal(puts()[0].json.archival_provider, 'gcs');
  assert.equal(api.callsTo('POST', '/api/admin/settings/archival/test').length, 1);
  assert.match(toast().message, /Archival configuration is valid/);
});

test('archival Test failures show the server message and network errors', async () => {
  await open({ 'POST /api/admin/settings/archival/test': { status: 400, body: { error: 'invalid credentials' } } });
  await openModal('Long-Term Archival');
  setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
  await flush();
  modalButton('Test').click();
  await tick(10);
  assert.equal(toast().title, 'Archival test failed');
  assert.equal(toast().message, 'invalid credentials');
  api.restore();
  api = mockApi(routes({ 'POST /api/admin/settings/archival/test': { networkError: true } }));
  modalButton('Test').click();
  await tick(10);
  assert.equal(toast().message, 'The server could not be reached.');
});

test('scans: auto and scheduled scan switches, with the cron field only when scheduling', async () => {
  await open();
  await openModal('Scans');
  const [auto, scheduled] = dialogEl().querySelectorAll('input[type="checkbox"]');
  assert.equal(dialogEl().querySelector('input.mono'), null);
  setEl(auto, true);
  setEl(scheduled, true);
  await flush();
  setEl(dialogEl().querySelector('input.mono'), '*/5 * * * *');
  await flush();
  modalButton('Save Settings').click();
  await flush();
  assert.equal(puts()[0].json.auto_scan_enabled, true);
  assert.equal(puts()[0].json.scheduled_scan_enabled, true);
  assert.equal(puts()[0].json.scheduled_scan_cron, '*/5 * * * *');
});

test('appearance: theme buttons apply and persist the preference', async () => {
  await open();
  await openModal('Appearance');
  assert.match(dialogEl().textContent, /Following system/);
  const button = (label) => [...dialogEl().querySelectorAll('.theme-options button')].find((b) => b.textContent.trim() === label);
  button('Dark').click();
  await flush();
  assert.equal(sharedState.themePreference, 'dark');
  assert.equal(sharedState.theme, 'dark');
  assert.equal(secureStorage.getItem('theme'), 'dark');
  assert.match(dialogEl().textContent, /Using dark theme/);
  assert.ok(button('Dark').classList.contains('active'));
  button('Light').click();
  await flush();
  assert.equal(sharedState.theme, 'light');
  button('Auto').click();
  await flush();
  assert.equal(sharedState.themePreference, 'auto');
  bodyButton('Done').click();
  await flush();
  assert.equal(dialogEl(), null);
  assert.equal(puts().length, 0, 'appearance never calls the settings API');
});

const pwFields = () => [...dialogEl().querySelectorAll('input[type="password"]')];
const submitPassword = async (current, next, confirm) => {
  const [c, n, f] = pwFields();
  setEl(c, current);
  setEl(n, next);
  setEl(f, confirm);
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
};

test('password change: each validation rule shows its own message and sends nothing', async () => {
  await open({ 'POST /api/user/change-password': { body: {} } });
  await openModal('Security');
  await submitPassword('old-pass', 'newpassword', 'different1');
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Passwords do not match/);
  await submitPassword('old-pass', 'short', 'short');
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /at least 8 characters/);
  await submitPassword('old-pass', 'x'.repeat(73), 'x'.repeat(73));
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /must not exceed 72 characters/);
  await submitPassword('', 'validpassword', 'validpassword');
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Current password is required/);
  assert.equal(api.callsTo('POST', '/api/user/change-password').length, 0);
  await submitPassword('old-pass', 'x'.repeat(72), 'x'.repeat(72));
  assert.equal(api.callsTo('POST', '/api/user/change-password').length, 1, 'exactly 72 characters is accepted');
});

test('password change: success signs out, clears credentials and goes to login', async () => {
  secureStorage.setItem('refresh_token', 'r');
  secureStorage.setItem('user', { id: 1 });
  await open({ 'POST /api/user/change-password': { body: {} } });
  await openModal('Security');
  await submitPassword('old-pass', 'brand-new-pass', 'brand-new-pass');
  const [post] = api.callsTo('POST', '/api/user/change-password');
  assert.deepEqual(post.body, { password: 'brand-new-pass', current_password: 'old-pass' });
  assert.equal(toast().title, 'Password updated');
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('refresh_token'), null);
  assert.equal(secureStorage.getItem('user'), null);
  assert.equal(sharedState.currentUser, null);
  assert.equal(dialogEl(), null);
  await flush();
  assert.equal(router.currentRoute.value.path, '/login');
});

test('password change: a wrong current password stays on the form with the server message', async () => {
  await open({ 'POST /api/user/change-password': { status: 401, body: { error: 'Current password is incorrect' } } });
  await openModal('Security');
  await submitPassword('wrong', 'brand-new-pass', 'brand-new-pass');
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Current password is incorrect/);
  assert.notEqual(secureStorage.getItem('token'), null, 'a wrong password does not sign the admin out');
  assert.equal(router.currentRoute.value.path, '/admin');
  assert.equal(api.callsTo('POST', '/api/user/change-password').length, 1, 'no refresh retry for a credential error');
});

test('password change: policy rejections (400/403) and network failures are shown', async () => {
  await open({ 'POST /api/user/change-password': { status: 400, body: { error: 'Password is too common' } } });
  await openModal('Security');
  await submitPassword('old-pass', 'password123', 'password123');
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /too common/);

  api.restore();
  api = mockApi(routes({ 'POST /api/user/change-password': { networkError: true } }));
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /System connection failed/);
  assert.equal(dialogEl().querySelector('button[type="submit"]').disabled, false);
});

test('password change: the button is disabled while updating and cancel clears the error', async () => {
  const g = gate();
  await open({ 'POST /api/user/change-password': () => g.hold({ status: 400, body: { error: 'nope' } }) });
  await openModal('Security');
  const [c, n, f] = pwFields();
  setEl(c, 'old-pass');
  setEl(n, 'brand-new-pass');
  setEl(f, 'brand-new-pass');
  await flush();
  const form = dialogEl().querySelector('form');
  submitEl(form);
  await flush(2);
  assert.match(modalButton('Updating...').textContent, /Updating\.\.\./);
  assert.equal(modalButton('Updating...').disabled, true);
  g.release();
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /nope/);
  modalButton('Cancel').click();
  await flush();
  await openModal('Security');
  assert.equal(dialogEl().querySelector('[role="alert"]'), null, 'the error does not leak into the next visit');
});

test('late responses after unmount are ignored', async () => {
  const g = gate();
  await open({ 'GET /api/admin/settings': () => g.hold({ status: 500, body: { error: 'late failure' } }) }, { settle: 3 });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.notEqual(toast().message, 'late failure');
});
