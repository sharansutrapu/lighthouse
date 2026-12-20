import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import AuditManager from '../../../src/components/AuditManager.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { admin, signIn, resetSession, byText, key, wrap, gate, held } from './_helpers.js';

const logs = [
  { id: 3, timestamp: '2024-03-05T10:30:00', username: 'alice', actor_type: 'user', ip: '10.0.0.5', category: 'container', action: 'delete', resource: 'web-1', status: 'Success', message: 'removed container', request_id: 'abcdef1234567890' },
  { id: 2, timestamp: 'not-a-date', username: '', action: 'update_settings', resource: 'settings', status: 'Denied', message: 'nope' },
  { id: 1, timestamp: '2024-03-04T08:00:00', username: 'bob', category: 'auth', action: 'login', resource: 'session', status: 'Started', message: '' },
];
const page = (over = {}) => ({ body: { items: logs, has_more: false, next_cursor: 0, ...over } });
const verified = { body: { valid: true, checked: 12, checkpoint_hash: 'abc', head_hash: 'deadbeef' } };

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetSession();
});

async function mountAudit(routes = {}, props = {}) {
  signIn(admin);
  api = mockApi({ 'GET /api/admin/audit': page(), 'GET /api/admin/audit/verify': verified, ...routes });
  wrapper = mount(AuditManager, { attachTo: document.body, props: { token: 'x', ...props } });
  await flush();
}
const auditCalls = () => api.callsTo('GET', '/api/admin/audit');
const lastQuery = () => auditCalls().at(-1).query;
const rows = () => wrapper.findAll('.audit-row');
const btn = (text) => byText(wrapper.element, 'button', text);
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });
const dateModal = () => document.body.querySelector('[aria-labelledby="audit-date-title"]');
const settingsModal = () => document.body.querySelector('[aria-labelledby="audit-settings-title"]');
const el = (id) => wrap(document.body.querySelector(`#${id}`));
const errorText = () => document.body.querySelector('.modal-card .audit-error span, .modal-card .form-error')?.textContent.trim();
const submitSettings = async () => {
  settingsModal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
};

test('loads page one and the chain status on mount and renders rows', async () => {
  await mountAudit();
  assert.deepEqual(auditCalls()[0].query, { paginated: 'true', limit: '50' });
  assert.equal(api.callsTo('GET', '/api/admin/audit/verify').length, 1);
  assert.match(auditCalls()[0].headers.authorization, /^Bearer /);
  assert.equal(rows().length, 3);
  const first = rows()[0];
  assert.match(first.text(), /alice/);
  assert.match(first.get('.date-part').text(), /Mar\s*5|5\s*Mar/);
  assert.equal(first.get('.time-part').text(), '10:30');
  assert.equal(first.get('.mini-avatar').text(), 'A');
  assert.equal(first.get('.actor-chip').text(), 'user');
  assert.equal(first.get('.ip-label').text(), '10.0.0.5');
  assert.equal(first.get('.category-pill').text(), 'container');
  assert.equal(first.get('.action-badge').text(), 'DELETE');
  assert.ok(first.get('.action-badge').classes().includes('action-danger'));
  assert.ok(first.get('.status-indicator').classes().includes('is-success'));
  assert.equal(first.get('.req-id-tag').text(), 'req:abcdef12');
  assert.equal(first.get('.truncate-msg').attributes('title'), 'removed container');

  const second = rows()[1];
  assert.match(second.get('.user-label').text(), /system/, 'missing user is shown as system');
  assert.equal(second.get('.mini-avatar').text(), '?');
  assert.equal(second.get('.date-part').text(), '—', 'unparseable timestamps degrade gracefully');
  assert.ok(second.get('.action-badge').classes().includes('action-warning'));
  assert.ok(second.get('.status-indicator').classes().includes('is-error'));
  assert.equal(second.get('.category-pill').text(), 'system');
  assert.ok(rows()[2].get('.action-badge').classes().includes('action-success'));
  assert.ok(rows()[2].get('.status-indicator').classes().includes('is-warning'));
  assert.deepEqual(wrapper.emitted('update-count'), [[3]]);
  assert.equal(api.unmatched.length, 0);
});

test('a bare array payload is accepted and never offers more pages', async () => {
  await mountAudit({ 'GET /api/admin/audit': { body: logs } });
  assert.equal(rows().length, 3);
  assert.equal(btn('Load more events'), undefined);
});

test('shows a loading message, then an empty state without Clear Filters when nothing is filtered', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ 'GET /api/admin/audit': held(g, page({ items: [] })), 'GET /api/admin/audit/verify': verified });
  wrapper = mount(AuditManager, { attachTo: document.body });
  await flush(1);
  assert.match(wrapper.get('[role="status"]').text(), /Loading audit logs/);
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'true');
  assert.equal(btn('Refresh').disabled, true);
  g.release();
  await flush();
  assert.match(wrapper.text(), /No Audit Logs Found/);
  assert.equal(btn('Clear Filters'), undefined);
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'false');
});

test('the empty state offers Clear Filters once a filter is active, which resets everything', async () => {
  await mountAudit();
  api.restore();
  api = mockApi({ 'GET /api/admin/audit': page({ items: [] }), 'GET /api/admin/audit/verify': verified });
  await wrapper.get('input[aria-label="Search audit log"]').setValue('zzz');
  await wrapper.get('input[aria-label="Filter by resource"]').setValue('res');
  await wrapper.get('input[aria-label="Search audit log"]').trigger('keyup', { key: 'Enter' });
  await flush();
  assert.equal(lastQuery().q, 'zzz');
  assert.equal(lastQuery().resource, 'res');
  await btn('Clear Filters').trigger('click');
  await flush();
  assert.deepEqual(lastQuery(), { paginated: 'true', limit: '50' });
  assert.equal(wrapper.get('input[aria-label="Search audit log"]').element.value, '');
  assert.equal(btn('Clear Filters'), undefined);
});

test('load errors are shown with Retry: server message, 403, fallback, network', async () => {
  await mountAudit({ 'GET /api/admin/audit': { status: 403, body: { error: 'Administrator access required' } } });
  assert.equal(wrapper.get('.audit-error').attributes('role'), 'alert');
  assert.match(wrapper.get('.audit-error').text(), /Administrator access required/);
  assert.equal(rows().length, 0);

  api.restore();
  api = mockApi({ 'GET /api/admin/audit': { status: 500, text: 'x' } });
  await wrapper.get('.audit-error button').trigger('click');
  await flush();
  assert.match(wrapper.get('.audit-error').text(), /Failed to load audit logs/);

  api.restore();
  api = mockApi({ 'GET /api/admin/audit': { networkError: true } });
  await wrapper.get('.audit-error button').trigger('click');
  await flush();
  assert.match(wrapper.get('.audit-error').text(), /Could not reach the server to load audit logs/);

  api.restore();
  api = mockApi({ 'GET /api/admin/audit': page() });
  await wrapper.get('.audit-error button').trigger('click');
  await flush();
  assert.equal(wrapper.find('.audit-error').exists(), false);
  assert.equal(rows().length, 3);
});

test('category chips, selects and Enter in the text inputs each re-query with the exact filters', async () => {
  await mountAudit();
  assert.ok(byText(wrapper.element, '.cat-chip', 'All').classes().includes('active'));
  await byText(wrapper.element, '.cat-chip', 'container').trigger('click');
  await flush();
  assert.equal(lastQuery().category, 'container');
  assert.ok(byText(wrapper.element, '.cat-chip', 'container').classes().includes('active'));
  assert.ok(!byText(wrapper.element, '.cat-chip', 'All').classes().includes('active'));

  await wrapper.get('select[aria-label="Filter by status"]').setValue('Denied');
  await flush();
  assert.equal(lastQuery().status, 'Denied');
  await wrapper.get('select[aria-label="Filter by actor type"]').setValue('pat');
  await flush();
  assert.equal(lastQuery().actor_type, 'pat');
  assert.equal(lastQuery().status, 'Denied', 'filters combine');
  assert.equal(lastQuery().category, 'container');

  await wrapper.get('input[aria-label="Filter by resource"]').setValue('  web  ');
  await wrapper.get('input[aria-label="Filter by resource"]').trigger('keyup', { key: 'Enter' });
  await flush();
  assert.equal(lastQuery().resource, 'web', 'values are trimmed');

  const before = auditCalls().length;
  await wrapper.get('input[aria-label="Search audit log"]').setValue('root');
  assert.equal(auditCalls().length, before, 'typing alone does not query');
  await wrapper.get('input[aria-label="Search audit log"]').trigger('keyup', { key: 'Enter' });
  await flush();
  assert.equal(lastQuery().q, 'root');
  await byText(wrapper.element, '.cat-chip', 'All').trigger('click');
  await flush();
  assert.equal('category' in lastQuery(), false);
  await btn('Refresh').trigger('click');
  await flush();
  assert.equal(auditCalls().length, before + 3);
});

test('Load more appends the next page using the cursor and disappears on the last page', async () => {
  const pages = (req) =>
    req.query.cursor === '40'
      ? { body: { items: [{ id: 0, timestamp: '2024-03-03T00:00:00', username: 'carol', action: 'stop', resource: 'db', status: 'Success', message: '' }], has_more: false, next_cursor: 0 } }
      : page({ has_more: true, next_cursor: 40 });
  const g = gate();
  await mountAudit({ 'GET /api/admin/audit': (req) => (req.query.cursor === '40' ? held(g, pages(req))() : pages(req)) });
  assert.equal(rows().length, 3);
  const more = btn('Load more events');
  more.element.click();
  await flush(1);
  assert.equal(btn('Loading...').disabled, true);
  btn('Loading...').element.click();
  g.release();
  await flush();
  const cursorCalls = auditCalls().filter((c) => c.query.cursor === '40');
  assert.equal(cursorCalls.length, 1, 'double click requests the page once');
  assert.equal(rows().length, 4);
  assert.match(rows()[3].text(), /carol/);
  assert.equal(btn('Load more events'), undefined);
  assert.deepEqual(wrapper.emitted('update-count').at(-1), [4]);
});

test('applying a filter while more pages exist restarts from the first page', async () => {
  await mountAudit({ 'GET /api/admin/audit': page({ has_more: true, next_cursor: 40 }) });
  await btn('Refresh').trigger('click');
  await flush();
  assert.equal('cursor' in lastQuery(), false);
  assert.equal(rows().length, 3, 'rows are replaced, not appended');
});

test('an older, slower response never replaces the result of a newer query', async () => {
  const g = gate();
  let n = 0;
  await mountAudit({
    'GET /api/admin/audit': () => {
      n += 1;
      return n === 1 ? held(g, page({ items: [{ id: 99, timestamp: '2024-01-01T00:00:00', username: 'stale', action: 'x', resource: 'r', status: 'Success', message: '' }] }))() : page();
    },
  });
  await btn('Refresh').element.click(); // button is disabled while the first load is in flight
  await byText(wrapper.element, '.cat-chip', 'auth').trigger('click');
  await flush();
  g.release();
  await flush();
  assert.equal(rows().length, 3);
  assert.ok(!wrapper.text().includes('stale'));
  assert.equal(wrapper.get('.premium-table-container').attributes('aria-busy'), 'false');
});

test('chain badge: verified, broken, re-verify, and failures', async () => {
  await mountAudit();
  const badge = () => wrapper.get('.chain-badge');
  assert.ok(badge().classes().includes('is-valid'));
  assert.match(badge().text(), /Chain verified \(12 chained, pruned checkpoint intact\)/);
  assert.match(badge().attributes('title'), /Verified 12 chained records\. Head: deadbeef/);

  api.restore();
  api = mockApi({ 'GET /api/admin/audit/verify': { body: { valid: false, first_broken_id: 7, reason: 'hash mismatch' } } });
  await badge().trigger('click');
  await flush();
  assert.ok(badge().classes().includes('is-broken'));
  assert.match(badge().text(), /Chain broken at #7: hash mismatch/);
  assert.match(badge().attributes('title'), /Broken at row #7/);

  api.restore();
  api = mockApi({ 'GET /api/admin/audit/verify': { status: 403, body: { error: 'Administrator access required' } } });
  await badge().trigger('click');
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'Administrator access required', type: 'error' });
  assert.equal(badge().element.disabled, false);

  api.restore();
  api = mockApi({ 'GET /api/admin/audit/verify': { networkError: true } });
  await badge().trigger('click');
  await flush();
  assert.equal(toast().message, 'Could not reach the server to verify the audit chain.');
});

test('the chain badge starts neutral, shows progress, and ignores clicks while verifying', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ 'GET /api/admin/audit': page(), 'GET /api/admin/audit/verify': held(g, verified) });
  wrapper = mount(AuditManager, { attachTo: document.body });
  await flush(1);
  assert.match(wrapper.get('.chain-badge').text(), /Verifying chain/);
  assert.equal(wrapper.get('.chain-badge').element.disabled, true);
  g.release();
  await flush();
  assert.match(wrapper.get('.chain-badge').text(), /Chain verified \(12 chained/);
});

test('a chain without a verification result shows as unverified when the first check fails', async () => {
  await mountAudit({ 'GET /api/admin/audit/verify': { status: 500, body: { error: 'boom' } } });
  assert.match(wrapper.get('.chain-badge').text(), /Chain unverified/);
  assert.ok(wrapper.get('.chain-badge').classes().includes('is-neutral'));
  assert.equal(toast().message, 'boom');
});

test('date window: presets fill the inputs, validation blocks bad ranges, Apply sends ISO instants and the label updates', async () => {
  await mountAudit();
  assert.match(btn('Filter Date').text(), /Filter Date/);
  await btn('Filter Date').trigger('click');
  await flush();
  assert.ok(dateModal());
  assert.equal(document.activeElement, el('audit-from').element, 'focus moves into the dialog');

  await wrap(byText(document.body, '.preset-tag', 'Last 7 Days').element).trigger('click');
  assert.ok(el('audit-from').element.value);
  assert.ok(el('audit-to').element.value);

  await el('audit-to').setValue('');
  await byText(document.body, '.modal-card-footer button', 'Apply Window').trigger('click');
  assert.equal(errorText(), 'Choose both a start and an end, or clear both.');
  await el('audit-from').setValue('2024-03-05T10:00');
  await el('audit-to').setValue('2024-03-01T10:00');
  await byText(document.body, '.modal-card-footer button', 'Apply Window').trigger('click');
  assert.equal(errorText(), 'The start must be before the end.');
  assert.equal(auditCalls().length, 1, 'invalid windows send nothing');
  await el('audit-to').trigger('input');
  assert.equal(errorText(), undefined, 'editing clears the message');

  await el('audit-from').setValue('2024-03-01T00:00');
  await el('audit-to').setValue('2024-03-02T10:30');
  await byText(document.body, '.modal-card-footer button', 'Apply Window').trigger('click');
  await flush();
  assert.equal(dateModal(), null);
  const end = new Date('2024-03-02T10:30');
  end.setSeconds(59, 999);
  assert.equal(lastQuery().from, new Date('2024-03-01T00:00').toISOString());
  assert.equal(lastQuery().to, end.toISOString(), 'upper bound includes the whole last minute');
  assert.match(btn('Mar').text(), /(?:Mar\s*1|1\s*Mar)\s*-\s*(?:Mar\s*2|2\s*Mar)/);
});

test('date window: Clear empties it, Cancel and Escape close without querying, Tab stays inside', async () => {
  await mountAudit();
  const before = auditCalls().length;
  await btn('Filter Date').trigger('click');
  await flush();
  await el('audit-from').setValue('2024-03-01T00:00');
  await byText(document.body, '.modal-card-footer button', 'Clear').trigger('click');
  assert.equal(el('audit-from').element.value, '');
  await byText(document.body, '.modal-card-footer button', 'Cancel').trigger('click');
  await flush();
  assert.equal(dateModal(), null);

  await btn('Filter Date').trigger('click');
  await flush();
  key(dateModal(), 'Escape');
  await flush();
  assert.equal(dateModal(), null);

  await btn('Filter Date').trigger('click');
  await flush();
  const focusables = [...dateModal().querySelectorAll('button, input')];
  const last = focusables.at(-1);
  last.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(auditCalls().length, before, 'no query from closing');
});

test('exporting requests the filtered export, downloads it, toasts, and refreshes the list', async (t) => {
  const g = gate();
  await mountAudit({ 'GET /api/admin/audit/export': held(g, { text: 'id,action\n1,delete' }) });
  const created = [];
  const revoked = [];
  const clicked = [];
  const delayed = [];
  const origs = {
    create: URL.createObjectURL,
    revoke: URL.revokeObjectURL,
    click: window.HTMLAnchorElement.prototype.click,
    timeout: globalThis.setTimeout,
  };
  URL.createObjectURL = (b) => { created.push(b); return 'blob:audit'; };
  URL.revokeObjectURL = (u) => revoked.push(u);
  window.HTMLAnchorElement.prototype.click = function click() { clicked.push({ href: this.href, download: this.download }); };
  globalThis.setTimeout = (fn, ms, ...rest) => (ms === 10000 ? (delayed.push(fn), 0) : origs.timeout(fn, ms, ...rest));
  t.after(() => {
    URL.createObjectURL = origs.create;
    URL.revokeObjectURL = origs.revoke;
    window.HTMLAnchorElement.prototype.click = origs.click;
    globalThis.setTimeout = origs.timeout;
  });

  await byText(wrapper.element, '.cat-chip', 'auth').trigger('click');
  await flush();
  const listCalls = auditCalls().length;
  btn('Export CSV').element.click();
  btn('Export CSV').element.click();
  await flush(1);
  assert.equal(btn('Export CSV').disabled, true, 'both export buttons are disabled while exporting');
  assert.equal(btn('Export JSON').disabled, true);
  g.release();
  await flush();

  const exportCalls = api.callsTo('GET', '/api/admin/audit/export');
  assert.equal(exportCalls.length, 1, 'double click exports once');
  assert.deepEqual(exportCalls[0].query, { category: 'auth', format: 'csv' }, 'no paging parameters on export');
  assert.deepEqual(clicked, [{ href: 'blob:audit', download: 'lighthouse-audit.csv' }]);
  assert.equal(document.body.querySelector('a[download]'), null);
  assert.deepEqual(toast(), { title: 'Exported', message: 'Audit log exported as CSV.', type: 'success' });
  assert.equal(auditCalls().length, listCalls + 1, 'list refreshed after export');
  assert.equal(btn('Export CSV').disabled, false);
  delayed[0]();
  assert.deepEqual(revoked, ['blob:audit']);
});

test('export failures are toasted: 403 message, fallback and network', async () => {
  await mountAudit({ 'GET /api/admin/audit/export': { status: 403, body: { error: 'export not permitted' } } });
  await btn('Export JSON').trigger('click');
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'export not permitted', type: 'error' });
  assert.equal(btn('Export JSON').disabled, false, 'can retry');

  api.restore();
  api = mockApi({ 'GET /api/admin/audit/export': { status: 500, text: 'x' } });
  await btn('Export JSON').trigger('click');
  await flush();
  assert.equal(toast().message, 'Export failed');

  api.restore();
  api = mockApi({ 'GET /api/admin/audit/export': { networkError: true } });
  await btn('Export JSON').trigger('click');
  await flush();
  assert.equal(toast().message, 'Export failed.');
  assert.equal(api.callsTo('GET', '/api/admin/audit/export')[0].query.format, 'json');
});

// ---- settings ----

const settingsBody = { retention_days: 90, shell_retention_days: 14, shell_record_input: false, syslog_addr: 'udp://logs:514', has_webhook_url: true };
const settingsRoutes = (over = {}) => ({ 'GET /api/admin/audit/settings': { body: settingsBody }, ...over });
const openSettings = async () => {
  await btn('Settings').trigger('click');
  await flush();
};

test('the settings dialog loads the current values; fields stay disabled until they arrive', async () => {
  const g = gate();
  await mountAudit({ 'GET /api/admin/audit/settings': held(g, { body: settingsBody }) });
  await btn('Settings').trigger('click');
  await flush(1);
  assert.match(settingsModal().textContent, /Loading current settings/);
  assert.equal(el('audit-retention').element.disabled, true);
  assert.equal(byText(settingsModal(), 'button', 'Save Settings').disabled, true, 'cannot save before settings are loaded');
  g.release();
  await flush();
  assert.equal(el('audit-retention').element.value, '90');
  assert.equal(el('audit-shell-retention').element.value, '14');
  assert.equal(el('audit-syslog').element.value, 'udp://logs:514');
  assert.equal(el('audit-webhook').element.value, '', 'stored webhook URL is never shown');
  assert.equal(el('audit-webhook').attributes('placeholder'), 'Leave blank to keep existing URL');
  assert.ok(settingsModal().querySelector('.configured-pill'));
  assert.equal(byText(settingsModal(), 'button', 'Save Settings').disabled, false);
});

test('settings load failures show a message with Retry; defaults are not saved by accident', async () => {
  await mountAudit({ 'GET /api/admin/audit/settings': { status: 403, body: { error: 'Administrator access required' } } });
  await openSettings();
  assert.equal(errorText(), 'Administrator access required');
  assert.equal(byText(settingsModal(), 'button', 'Save Settings').disabled, true);

  api.restore();
  api = mockApi({ 'GET /api/admin/audit/settings': { networkError: true } });
  await byText(settingsModal(), 'button', 'Retry').trigger('click');
  await flush();
  assert.equal(errorText(), 'Could not reach the server to load the current settings.');

  api.restore();
  api = mockApi({ 'GET /api/admin/audit/settings': { status: 500, text: 'x' } });
  await byText(settingsModal(), 'button', 'Retry').trigger('click');
  await flush();
  assert.equal(errorText(), 'Could not load the current settings.');

  api.restore();
  api = mockApi(settingsRoutes());
  await byText(settingsModal(), 'button', 'Retry').trigger('click');
  await flush();
  assert.equal(errorText(), undefined);
  assert.equal(byText(settingsModal(), 'button', 'Save Settings').disabled, false);
  assert.equal(byText(settingsModal(), 'button', 'Retry'), undefined);
});

test('saving settings PUTs the trimmed values once, toasts, closes and refreshes the log; double submit sends once', async () => {
  const g = gate();
  await mountAudit(settingsRoutes({ 'PUT /api/admin/audit/settings': held(g, { body: {} }) }));
  await openSettings();
  await el('audit-retention').setValue('120');
  await el('audit-shell-retention').setValue('0');
  await wrap(settingsModal().querySelector('.checkbox-row input')).setValue(true);
  assert.match(settingsModal().textContent, /enabling input recording captures typed passwords/);
  await el('audit-syslog').setValue('  tcp://siem:6514  ');
  await el('audit-webhook').setValue(' https://siem.example.com/audit ');
  const listCalls = auditCalls().length;
  settingsModal().dispatchEvent(new Event('submit', { cancelable: true }));
  settingsModal().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  assert.equal(byText(settingsModal(), 'button', 'Saving...').disabled, true);
  assert.equal(byText(settingsModal(), 'button', 'Cancel').disabled, true);
  key(settingsModal(), 'Escape');
  await flush(1);
  assert.ok(settingsModal(), 'cannot be dismissed while saving');
  g.release();
  await flush();
  const puts = api.callsTo('PUT', '/api/admin/audit/settings');
  assert.equal(puts.length, 1);
  assert.deepEqual(puts[0].json, {
    retention_days: 120,
    shell_retention_days: 0,
    shell_record_input: true,
    syslog_addr: 'tcp://siem:6514',
    webhook_url: 'https://siem.example.com/audit',
    clear_webhook_url: false,
  });
  assert.deepEqual(toast(), { title: 'Saved', message: 'Audit & shell settings updated.', type: 'success' });
  assert.equal(settingsModal(), null);
  assert.equal(auditCalls().length, listCalls + 1);
});

test('clearing the stored webhook disables the URL field and sends clear_webhook_url', async () => {
  await mountAudit(settingsRoutes({ 'PUT /api/admin/audit/settings': { body: {} } }));
  await openSettings();
  await wrap(byText(settingsModal(), 'label', 'Clear stored webhook URL').element.querySelector('input')).setValue(true);
  assert.equal(el('audit-webhook').element.disabled, true);
  await submitSettings();
  const [put] = api.callsTo('PUT', '/api/admin/audit/settings');
  assert.equal(put.json.clear_webhook_url, true);
  assert.equal(put.json.webhook_url, '');
});

test('retention values are validated: negative, fractional, too large and blank are rejected without a request', async () => {
  await mountAudit(settingsRoutes({ 'PUT /api/admin/audit/settings': { body: {} } }));
  await openSettings();
  const message = 'Retention must be a whole number of days between 0 and 36500.';
  for (const bad of ['-1', '1.5', '36501', '']) {
    await el('audit-retention').setValue(bad);
    await submitSettings();
    assert.equal(errorText(), message, `retention ${JSON.stringify(bad)}`);
  }
  await el('audit-retention').setValue('30');
  await el('audit-shell-retention').setValue('-3');
  await submitSettings();
  assert.equal(errorText(), message);
  assert.equal(api.callsTo('PUT', '/api/admin/audit/settings').length, 0);
  await el('audit-shell-retention').setValue('36500');
  await submitSettings();
  assert.equal(api.callsTo('PUT', '/api/admin/audit/settings').length, 1, 'the upper bound itself is valid');
});

test('settings save failures stay in the dialog: 400, 403, fallback and network', async () => {
  await mountAudit(settingsRoutes({ 'PUT /api/admin/audit/settings': { status: 400, body: { error: 'syslog target is not a valid address' } } }));
  await openSettings();
  await submitSettings();
  assert.equal(errorText(), 'syslog target is not a valid address');
  assert.ok(settingsModal());
  assert.equal(byText(settingsModal(), 'button', 'Save Settings').disabled, false);
  assert.equal(byText(settingsModal(), 'button', 'Retry'), undefined, 'Retry is only for loading');

  api.restore();
  api = mockApi({ 'PUT /api/admin/audit/settings': { status: 403, body: { error: 'Administrator access required' } } });
  await submitSettings();
  assert.equal(errorText(), 'Administrator access required');

  api.restore();
  api = mockApi({ 'PUT /api/admin/audit/settings': { status: 500, text: 'x' } });
  await submitSettings();
  assert.equal(errorText(), 'Failed to update settings');

  api.restore();
  api = mockApi({ 'PUT /api/admin/audit/settings': { networkError: true } });
  await submitSettings();
  assert.equal(errorText(), 'Network error. Please try again.');
  assert.equal(sharedState.toast.visible, false);
});

test('Cancel, the close button and Escape dismiss the settings dialog without saving', async () => {
  await mountAudit(settingsRoutes());
  await openSettings();
  await byText(settingsModal(), 'button', 'Cancel').trigger('click');
  assert.equal(settingsModal(), null);
  await openSettings();
  await wrap(settingsModal().querySelector('.close-btn')).trigger('click');
  assert.equal(settingsModal(), null);
  await openSettings();
  key(settingsModal(), 'Escape');
  await flush();
  assert.equal(settingsModal(), null);
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 0);
});

test('embedded mode is reflected on the table container', async () => {
  await mountAudit({}, { embedded: true });
  assert.ok(wrapper.get('.premium-table-container').classes().includes('embedded'));
});

test('responses arriving after unmount are ignored', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ 'GET /api/admin/audit': held(g, page()), 'GET /api/admin/audit/verify': held(g, verified) });
  wrapper = mount(AuditManager, { attachTo: document.body });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});
