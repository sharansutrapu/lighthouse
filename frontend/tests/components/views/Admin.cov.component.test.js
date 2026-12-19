import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  resetSession, signIn, mountView, bodyButton, dialogEl, setEl, importView, gate, ADMIN, VIEWER,
} from './_helpers.js';

const Admin = await importView('views/Admin.vue');

const stub = (name, key, count) =>
  defineComponent({
    name,
    props: ['token', 'embedded'],
    emits: ['update-count'],
    setup(props, { emit, expose }) {
      expose({ openCreateModal: () => { stub.opened[key] = (stub.opened[key] || 0) + 1; } });
      return () => h('div', { class: `manager-stub ${key}` }, [h('button', { class: `emit-${key}`, onClick: () => emit('update-count', count) }, 'emit')]);
    },
  });
stub.opened = {};
const stubs = {
  UserManager: stub('UserManager', 'users', 7),
  TeamManager: stub('TeamManager', 'teams', 3),
  AuditManager: stub('AuditManager', 'audit', 42),
  AlertsManager: stub('AlertsManager', 'alerts', 5),
};

let api;
let wrapper;

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  sharedState.themePreference = 'auto';
  stub.opened = {};
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

async function open(extra = {}) {
  api = mockApi({
    'GET /api/admin/settings': { body: { metrics_retention_days: 30, backup_enabled: false, archival_enabled: false } },
    'GET /api/admin/alerts/rules': { body: [] },
    'GET /api/admin/alerts/history': { body: [] },
    'PUT /api/admin/settings': { body: {} },
    'POST /api/admin/settings/backup/test': { body: {} },
    'POST /api/admin/settings/archival/test': { body: {} },
    ...extra,
  });
  ({ wrapper } = await mountView(Admin, { path: '/admin', global: { stubs } }));
}
const tab = (label) => wrapper.findAll('.admin-tab').find((t) => t.text() === label);
const card = (title) => wrapper.findAll('.settings-card').find((c) => c.find('h3').text() === title);
const metric = (label) => wrapper.findAll('.page-metric-card').find((c) => c.find('.stat-label').text() === label).find('.stat-value').text();
const byPlaceholder = (placeholder, index = 0) => [...dialogEl().querySelectorAll('[placeholder]')].filter((el) => el.getAttribute('placeholder') === placeholder)[index];
const save = async () => {
  bodyButton('Save Settings').click();
  await flush();
};
const puts = () => api.callsTo('PUT', '/api/admin/settings');
const modal = async (title, via = 'click') => {
  await tab('Settings').trigger('click');
  if (via === 'click') await card(title).trigger('click');
  else await card(title).trigger('keydown', { key: 'Enter' });
  await flush(2);
};

test('every tab and the hero actions are reachable (audit tab, alerts action, count events)', async () => {
  await open();
  await tab('Users').trigger('click');
  assert.ok(tab('Users').classes().includes('active'));
  await tab('Audit Log').trigger('click');
  assert.ok(tab('Audit Log').classes().includes('active'));
  assert.equal(wrapper.find('.page-hero-actions button').exists(), false);

  await tab('Alerts').trigger('click');
  const action = wrapper.find('.page-hero-actions button');
  assert.match(action.text(), /New Alert Rule/);
  await action.trigger('click');
  assert.equal(stub.opened.alerts, 1);
  await wrapper.find('.emit-alerts').trigger('click');
  assert.equal(metric('Alerts'), '5');

  await tab('Teams').trigger('click');
  await wrapper.find('.page-hero-actions button').trigger('click');
  assert.equal(stub.opened.teams, 1);
  await tab('Users').trigger('click');
  await wrapper.find('.page-hero-actions button').trigger('click');
  assert.equal(stub.opened.users, 1);
});

test('non-admins see no Add-alert action and cannot reach settings', async () => {
  signIn(VIEWER);
  await open();
  assert.equal(tab('Settings'), undefined);
  assert.equal(tab('Alerts'), undefined);
  await wrapper.find('.page-metric-card.active, .page-metric-card[style*="cursor"]').trigger('click');
  assert.equal(wrapper.find('.page-hero-actions button').exists(), false, 'alerts action is admin-only');
  assert.match(wrapper.text(), /Admin access required/);
});

test('each settings card opens with Enter on the card itself, not on a child', async () => {
  await open();
  await tab('Settings').trigger('click');
  const expected = {
    'Data Retention Policy': 'Data Retention Policy',
    'Email Delivery (SMTP)': 'Email Delivery (SMTP)',
    'Alert Destinations': 'Alert Destinations',
    'Automated Backups': 'Automated Cloud Backups',
    'Long-Term Archival': 'Long-Term Archival',
    'Single Sign-On (OAuth)': 'Single Sign-On (Google OAuth)',
    Profile: 'Profile Info',
    Security: 'Update Password',
    Scans: 'Vulnerability Scans',
    Appearance: 'Appearance Settings',
  };
  for (const [cardTitle, modalTitle] of Object.entries(expected)) {
    const el = card(cardTitle);
    await el.find('h3').trigger('keydown', { key: 'Enter' });
    assert.equal(dialogEl(), null, `${cardTitle}: Enter on a child does nothing`);
    const event = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    el.element.dispatchEvent(event);
    await flush(2);
    assert.equal(event.defaultPrevented, true);
    assert.equal(dialogEl().getAttribute('aria-label'), modalTitle);
    document.body.querySelector('.modal-close').click();
    await flush(2);
    assert.equal(dialogEl(), null);
  }
});

test('SMTP username and every destination URL are saved', async () => {
  await open();
  await modal('Email Delivery (SMTP)');
  setEl(byPlaceholder('hello@example.com'), 'mailer@example.com');
  await save();
  assert.equal(puts()[0].json.smtp_user, 'mailer@example.com');

  await modal('Alert Destinations');
  setEl(byPlaceholder('https://<tenant>.webhook.office.com/...'), 'https://teams.example/hook');
  setEl(byPlaceholder('https://chat.googleapis.com/v1/spaces/...'), 'https://chat.example/hook');
  setEl(byPlaceholder('https://api.yourdomain.com/webhooks'), 'https://generic.example/hook');
  await save();
  assert.equal(puts()[1].json.msteams_webhook_url, 'https://teams.example/hook');
  assert.equal(puts()[1].json.gchat_webhook_url, 'https://chat.example/hook');
  assert.equal(puts()[1].json.generic_webhook_url, 'https://generic.example/hook');
});

test('SSO: the client secret can be replaced', async () => {
  await open();
  await modal('Single Sign-On (OAuth)');
  setEl(dialogEl().querySelector('input[type="password"]'), 'new-google-secret');
  await save();
  assert.equal(puts()[0].json.google_client_secret, 'new-google-secret');
});

for (const [provider, fields] of [
  ['s3', [['s3.amazonaws.com', 'endpoint'], ['us-east-1', 'region'], ['my-backups', 'bucket'], ['AKIA...', 'auth1']]],
  ['gcs', [['my-gcs-bucket', 'bucket'], ['{"type": "service_account", ...}', 'auth1']]],
  ['azure', [['my-container', 'bucket'], ['my-storage-account', 'auth1']]],
]) {
  test(`backup (${provider}): provider specific credentials and schedule are saved and Test uses them`, async () => {
    await open();
    await modal('Automated Backups');
    assert.equal(dialogEl().querySelector('select'), null, 'provider options stay hidden until enabled');
    const toggle = dialogEl().querySelector('input[type="checkbox"]');
    setEl(toggle, true);
    await flush();
    setEl(dialogEl().querySelector('select'), provider);
    await flush();
    setEl(byPlaceholder('0 0 * * * (Daily at midnight)'), '5 4 * * *');
    for (const [placeholder, key] of fields) setEl(byPlaceholder(placeholder), `${provider}-${key}`);
    const secret = dialogEl().querySelector('input[type="password"]');
    if (secret) setEl(secret, `${provider}-secret`);
    await flush();
    bodyButton('Test').click();
    await flush(4);
    const body = puts()[0].json;
    assert.equal(body.backup_provider, provider);
    assert.equal(body.backup_cron, '5 4 * * *');
    for (const [, key] of fields) assert.equal(body[`backup_${key}`], `${provider}-${key}`);
    if (secret) assert.equal(body.backup_auth2, `${provider}-secret`);
    assert.equal(api.callsTo('POST', '/api/admin/settings/backup/test').length, 1);
  });

  test(`archival (${provider}): provider specific credentials, schedule and data kinds are saved`, async () => {
    await open();
    await modal('Long-Term Archival');
    setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
    await flush();
    const [metrics, logs] = [...dialogEl().querySelectorAll('.premium-checkbox')];
    setEl(metrics, true);
    setEl(logs, true);
    setEl(dialogEl().querySelector('select'), provider);
    await flush();
    setEl(byPlaceholder('0 * * * *'), '15 * * * *');
    const placeholders = {
      s3: [['my-archival-bucket', 'bucket'], ['us-east-1', 'region'], ['https://...', 'endpoint'], ['AKIA...', 'auth1']],
      gcs: [['my-archival-bucket', 'bucket'], ['{"type": "service_account", ...}', 'auth1']],
      azure: [['my-archival-container', 'bucket'], ['my-storage-account', 'auth1']],
    }[provider];
    for (const [placeholder, key] of placeholders) setEl(byPlaceholder(placeholder), `${provider}-${key}`);
    const secret = dialogEl().querySelector('input[type="password"]');
    if (secret) setEl(secret, `${provider}-secret`);
    await flush();
    await save();
    const body = puts()[0].json;
    assert.equal(body.archival_provider, provider);
    assert.equal(body.archival_cron, '15 * * * *');
    assert.equal(body.archive_metrics, true);
    assert.equal(body.archive_logs, true);
    for (const [, key] of placeholders) assert.equal(body[`archival_${key}`], `${provider}-${key}`);
    if (secret) assert.equal(body.archival_auth2, `${provider}-secret`);
  });
}

test('the scheduled-scan cron is saved when scheduling is enabled', async () => {
  await open();
  await modal('Scans');
  const [auto, scheduled] = dialogEl().querySelectorAll('input[type="checkbox"]');
  setEl(auto, true);
  setEl(scheduled, true);
  await flush();
  setEl(byPlaceholder('0 0 * * * (Daily at midnight)'), '0 3 * * *');
  await save();
  assert.deepEqual(
    { a: puts()[0].json.auto_scan_enabled, s: puts()[0].json.scheduled_scan_enabled, c: puts()[0].json.scheduled_scan_cron },
    { a: true, s: true, c: '0 3 * * *' },
  );
});

test('Escape closes an open modal and discards edits', async () => {
  await open();
  await modal('Email Delivery (SMTP)');
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await flush(2);
  assert.equal(dialogEl(), null);
  assert.equal(puts().length, 0);
});

test('appearance and profile for a restricted (non-admin flag) account are never reachable from the tab bar', async () => {
  signIn({ id: 3, username: 'ghost', is_admin: 'yes' });
  await open();
  assert.equal(tab('Settings'), undefined);
});

test('the Profile card opens on click; a demoted account sees the staff badge in the open dialog', async () => {
  await open();
  await modal('Profile');
  assert.match(dialogEl().textContent, /Administrator/);
  sharedState.currentUser = { ...sharedState.currentUser, is_admin: false };
  await flush(2);
  assert.match(dialogEl().textContent, /Staff member/);
  assert.match(wrapper.text(), /Admin access required/, 'the settings panel itself is withdrawn');
});

test('a stored retention of 0 is shown and saved as the 30 day default', async () => {
  await open({ 'GET /api/admin/settings': { body: { metrics_retention_days: 0 } } });
  assert.equal(metric('Retention'), '30 Days');
  await modal('Data Retention Policy');
  await save();
  assert.equal(puts()[0].json.metrics_retention_days, 30);
});

test('an unreachable settings endpoint is reported once and blocks saving', async () => {
  await open({ 'GET /api/admin/settings': { networkError: true } });
  assert.equal(sharedState.toast.message, 'Failed to load settings. The server could not be reached.');
  await modal('Data Retention Policy');
  await save();
  assert.equal(puts().length, 0);
  assert.match(sharedState.toast.message, /Settings have not loaded yet/);
});

test('metric requests that finish after the page was left are ignored', async () => {
  const rules = gate();
  const history = gate();
  const settings = gate();
  api = mockApi({
    'GET /api/admin/settings': () => settings.hold({ body: {} }),
    'GET /api/admin/alerts/rules': () => rules.hold({ body: [{ id: 1 }] }),
    'GET /api/admin/alerts/history': () => history.hold({ body: [{ id: 1 }] }),
  });
  ({ wrapper } = await mountView(Admin, { path: '/admin', global: { stubs }, settle: 1 }));
  wrapper.unmount();
  wrapper = null;
  rules.release();
  history.release();
  settings.release();
  await flush();

  const failing = gate();
  api.restore();
  api = mockApi({
    'GET /api/admin/settings': () => failing.hold({ networkError: true }),
    'GET /api/admin/alerts/rules': () => failing.hold({ networkError: true }),
    'GET /api/admin/alerts/history': () => failing.hold({ networkError: true }),
  });
  ({ wrapper } = await mountView(Admin, { path: '/admin', global: { stubs }, settle: 1 }));
  wrapper.unmount();
  wrapper = null;
  failing.release();
  await flush();
  assert.equal(sharedState.toast.visible, false);
});

test('archival Test does not run when saving the settings fails', async () => {
  await open({ 'PUT /api/admin/settings': { status: 400, body: { error: 'invalid cron' } } });
  await modal('Long-Term Archival');
  setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
  await flush();
  bodyButton('Test').click();
  await flush(4);
  assert.equal(api.callsTo('POST', '/api/admin/settings/archival/test').length, 0);
  assert.equal(sharedState.toast.message, 'invalid cron');
  assert.equal(bodyButton('Test').disabled, false);
});