import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { admin, signIn, resetSession, byText, key, wrap, gate, held, installRegistry } from './_helpers.js';

const HistoryDetailPanel = defineComponent({
  props: { entry: Object },
  setup: (props) => () => h('div', { class: 'detail-slot' }, `slot sees ${props.entry?.container_name}`),
});
const IncidentsTab = defineComponent({ setup: () => () => h('div', { class: 'incidents-tab' }, 'incidents here') });
installRegistry({
  './alerting/index.js': {
    default: {
      slots: [
        { slot: 'alerts-tab', tab: { id: 'incidents', label: 'Incidents' }, component: IncidentsTab },
        { slot: 'alerts-tab', tab: { id: 'secret', label: 'Admin Only Tab' }, component: IncidentsTab, visible: (u) => u?.is_admin },
        { slot: 'alert-history-detail', component: HistoryDetailPanel },
      ],
    },
  },
});
const { default: AlertsManager } = await import('../../../src/components/AlertsManager.vue');

const BASE = '/api/admin/alerts';
const rules = () => [
  { id: 1, name: 'Crash alert', container_pattern: '^web-.*$', event_types: 'die,oom', log_pattern: '(?i)fatal', cooldown_seconds: 300, enable_slack: true, enabled: true, metric_cpu_threshold: 80, metric_mem_threshold: 512, metric_mem_unit: 'mb', exit_code_filter: 'nonzero' },
  { id: 2, name: 'Host disk', container_pattern: 'system', event_types: '', cooldown_seconds: 45, enable_email: true, enabled: false, metric_storage_threshold: 90 },
  { id: 3, name: 'Legacy', container_pattern: '.*', event_types: 'die,health_status: unhealthy', cooldown_seconds: 7200, enable_generic_webhook: true, enabled: true },
];
const historyRows = () => [
  { id: 11, timestamp: '2024-03-05T10:30:00', rule_name: 'Crash alert', container_name: 'web-1', alert_type: 'event', delivery_channel: 'slack', delivery_status: 'delivered', details: 'web-1 died', node_id: 'node-a' },
  { id: 12, timestamp: 'bad', rule_name: '', container_name: 'db', alert_type: 'metric_cpu', delivery_status: 'suppressed: silence', details: 'cpu high' },
  { id: 13, timestamp: '2024-03-04T08:00:00', rule_name: 'Host disk', container_name: 'system', alert_type: 'weird', delivery_channel: 'email', delivery_status: 'Failed: smtp', details: 'disk 95%' },
];

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  sharedState.deploymentMode = 'standalone';
  resetSession();
});

async function mountAlerts(routes = {}, user = admin) {
  signIn(user);
  api = mockApi({
    [`GET ${BASE}/rules`]: { body: rules() },
    [`GET ${BASE}/history`]: { body: historyRows() },
    ...routes,
  });
  wrapper = mount(AlertsManager, { attachTo: document.body });
  await flush();
}
const rows = () => wrapper.findAll('tbody tr');
const rowOf = (name) => rows().find((r) => r.text().includes(name));
const btn = (text) => byText(wrapper.element, 'button', text);
const tab = (label) => byText(wrapper.element, '[role="tab"]', label);
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });
const editor = () => document.body.querySelector('[aria-labelledby="alert-editor-title"]');
const deleteModal = () => document.body.querySelector('[aria-labelledby="alert-delete-title"]');
const clearModal = () => document.body.querySelector('[aria-labelledby="alert-clear-title"]');
const bulkModal = () => document.body.querySelector('[aria-labelledby="alert-bulk-title"]');
const detailsModal = () => document.body.querySelector('[aria-labelledby="alert-details-title"]');
const f = (id) => wrap(document.body.querySelector(`#${id}`));
const chip = (label) => wrap(byText(document.body, 'label.choice-chip', label).element.querySelector('input'));
const channel = (label) => wrap(byText(document.body, 'label.check-pill', label).element.querySelector('input'));
const formError = () => document.body.querySelector('.form-error')?.textContent.trim();
const sent = (method, path) => api.callsTo(method, path);
const submit = async () => {
  editor().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
};
const openCreate = async () => {
  wrapper.vm.openCreateModal();
  await flush();
};
const validRule = async () => {
  await f('rule-name').setValue('  My rule  ');
  await chip('Container Die').setValue(true);
  await channel('Slack').setValue(true);
};
const showHistory = async () => {
  await tab('Alert History').trigger('click');
  await flush();
};

test('lists rules with criteria chips, cooldowns, status and tab counts; reports the count', async () => {
  await mountAlerts();
  assert.equal(rows().length, 3);
  assert.deepEqual(wrapper.emitted('update-count'), [[3]]);
  assert.equal(tab('Active Rules').get('.tab-count').text(), '3');
  const crash = rowOf('Crash alert');
  assert.match(crash.text(), /\^web-\.\*\$/);
  assert.match(crash.text(), /Container Die/);
  assert.match(crash.text(), /OOM Kill/);
  assert.match(crash.text(), /\(\?i\)fatal/);
  assert.match(crash.text(), /CPU > 80%/);
  assert.match(crash.text(), /Mem > 512 MB/);
  assert.match(crash.text(), /Exit code ≠ 0/);
  assert.match(crash.get('.cooldown-badge').text(), /5m/);
  assert.match(rowOf('Host disk').text(), /Disk > 90%/);
  assert.match(rowOf('Host disk').get('.cooldown-badge').text(), /45s/);
  assert.match(rowOf('Legacy').get('.cooldown-badge').text(), /2h/);
  assert.match(rowOf('Legacy').text(), /health_status: unhealthy/, 'unknown event tokens are shown as-is');
  assert.equal(crash.get('[role="switch"]').attributes('aria-checked'), 'true');
  assert.equal(rowOf('Host disk').get('[role="switch"]').attributes('aria-checked'), 'false');
  assert.ok(rowOf('Host disk').classes().includes('disabled-row'));
});

test('shows skeletons while loading and an empty state that opens the editor', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ [`GET ${BASE}/rules`]: held(g, { body: [] }) });
  wrapper = mount(AlertsManager, { attachTo: document.body });
  await flush(1);
  assert.equal(wrapper.findAll('.rule-card.skeleton').length, 3);
  assert.equal(btn('Refresh').disabled, true);
  g.release();
  await flush();
  assert.equal(wrapper.get('.empty-title').text(), 'No Alert Rules');
  await btn('Create First Rule').trigger('click');
  await flush();
  assert.ok(editor());
  assert.equal(tab('Active Rules').find('.tab-count').exists(), false);
});

test('a non-array rules answer is treated as empty', async () => {
  await mountAlerts({ [`GET ${BASE}/rules`]: { body: { nope: 1 } } });
  assert.equal(wrapper.get('.empty-title').text(), 'No Alert Rules');
});

test('rule load errors show a message and Retry: 403, fallback, network', async () => {
  await mountAlerts({ [`GET ${BASE}/rules`]: { status: 403, body: { error: 'Administrator access required' } } });
  assert.equal(wrapper.get('.empty-title').text(), 'Could not load alert rules');
  assert.equal(wrapper.get('.empty-text').text(), 'Administrator access required');
  assert.equal(btn('Create First Rule'), undefined, 'no create call-to-action while the list failed to load');

  api.restore();
  api = mockApi({ [`GET ${BASE}/rules`]: { status: 500, text: 'x' } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(wrapper.get('.empty-text').text(), 'Failed to load alert rules');

  api.restore();
  api = mockApi({ [`GET ${BASE}/rules`]: { networkError: true } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(wrapper.get('.empty-text').text(), 'Network error loading rules');

  api.restore();
  api = mockApi({ [`GET ${BASE}/rules`]: { body: rules() } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(rows().length, 3);
});

test('an older, slower rule list never replaces a newer one', async () => {
  const g = gate();
  let n = 0;
  await mountAlerts({
    [`GET ${BASE}/rules`]: () => {
      n += 1;
      return n === 1 ? held(g, { body: [{ id: 99, name: 'stale', container_pattern: '.*', event_types: 'die' }] })() : { body: rules() };
    },
    [`POST ${BASE}/rules`]: { status: 201, body: {} },
  });
  await openCreate();
  await validRule();
  await submit(); // saving reloads the list while the first load is still pending
  g.release();
  await flush();
  assert.equal(n, 2);
  assert.ok(!wrapper.text().includes('stale'));
  assert.equal(rows().length, 3);
});

// ---- toggle ----

test('the status switch PUTs the new enabled flag, toasts and updates the row', async () => {
  await mountAlerts({ [`PUT ${BASE}/rules/:id/toggle`]: { body: {} } });
  const sw = () => rowOf('Crash alert').get('[role="switch"]');
  await sw().trigger('click');
  await flush();
  const [put] = sent('PUT', `${BASE}/rules/1/toggle`);
  assert.deepEqual(put.body, { enabled: 'false' });
  assert.deepEqual(toast(), { title: 'Updated', message: 'Rule "Crash alert" disabled', type: 'success' });
  assert.equal(sw().attributes('aria-checked'), 'false');
  assert.match(sw().attributes('aria-label'), /Enable rule Crash alert/);
  await sw().trigger('click');
  await flush();
  assert.deepEqual(sent('PUT', `${BASE}/rules/1/toggle`)[1].body, { enabled: 'true' });
});

test('toggle failures are toasted and leave the row unchanged; only one toggle runs at a time', async () => {
  const g = gate();
  await mountAlerts({ [`PUT ${BASE}/rules/:id/toggle`]: held(g, { status: 403, body: { error: 'not allowed' } }) });
  const sw = rowOf('Crash alert').get('[role="switch"]');
  await sw.trigger('click');
  await flush(1);
  assert.equal(sw.element.disabled, true);
  await rowOf('Legacy').get('[role="switch"]').trigger('click');
  g.release();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 1);
  assert.deepEqual(toast(), { title: 'Error', message: 'not allowed', type: 'error' });
  assert.equal(sw.attributes('aria-checked'), 'true');

  api.restore();
  api = mockApi({ [`PUT ${BASE}/rules/:id/toggle`]: { status: 500, text: 'x' } });
  await sw.trigger('click');
  await flush();
  assert.equal(toast().message, 'Failed to toggle rule');

  api.restore();
  api = mockApi({ [`PUT ${BASE}/rules/:id/toggle`]: { networkError: true } });
  await sw.trigger('click');
  await flush();
  assert.equal(toast().message, 'Failed to toggle rule');
});

// ---- delete ----

test('deleting asks first: Cancel, Escape and a backdrop press send nothing; Confirm DELETEs once and reloads', async () => {
  const g = gate();
  await mountAlerts({ [`DELETE ${BASE}/rules/:id`]: held(g, { status: 204 }) });
  await rowOf('Legacy').get('button[aria-label="Delete rule Legacy"]').trigger('click');
  await flush();
  assert.match(deleteModal().textContent, /delete\s*Legacy/);
  assert.equal(document.activeElement, byText(deleteModal(), 'button', 'Cancel').element);
  await byText(deleteModal(), 'button', 'Cancel').trigger('click');
  assert.equal(deleteModal(), null);
  await rowOf('Legacy').get('button[aria-label="Delete rule Legacy"]').trigger('click');
  await flush();
  key(deleteModal(), 'Escape');
  await flush();
  assert.equal(deleteModal(), null);
  await rowOf('Legacy').get('button[aria-label="Delete rule Legacy"]').trigger('click');
  await flush();
  deleteModal().parentElement.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush();
  assert.equal(deleteModal(), null);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0, 'cancel => nothing sent');

  await rowOf('Legacy').get('button[aria-label="Delete rule Legacy"]').trigger('click');
  await flush();
  const confirm = byText(deleteModal(), 'button', 'Confirm delete');
  confirm.element.click();
  confirm.element.click();
  await flush(1);
  assert.equal(byText(deleteModal(), 'button', 'Deleting').disabled, true);
  key(deleteModal(), 'Escape');
  await flush(1);
  assert.ok(deleteModal(), 'cannot be dismissed mid-request');
  g.release();
  await flush();
  assert.equal(sent('DELETE', `${BASE}/rules/3`).length, 1);
  assert.deepEqual(toast(), { title: 'Success', message: 'Alert rule deleted', type: 'success' });
  assert.equal(deleteModal(), null);
  assert.equal(sent('GET', `${BASE}/rules`).length, 2, 'the list reloads');
});

test('delete failures are toasted and keep the dialog: 403, fallback and network', async () => {
  await mountAlerts({ [`DELETE ${BASE}/rules/:id`]: { status: 403, body: { error: 'cannot delete' } } });
  await rowOf('Legacy').get('button[aria-label="Delete rule Legacy"]').trigger('click');
  await flush();
  byText(deleteModal(), 'button', 'Confirm delete').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'cannot delete', type: 'error' });
  assert.ok(deleteModal());

  api.restore();
  api = mockApi({ [`DELETE ${BASE}/rules/:id`]: { status: 500, text: 'x' } });
  byText(deleteModal(), 'button', 'Confirm delete').element.click();
  await flush();
  assert.equal(toast().message, 'Failed to delete rule');

  api.restore();
  api = mockApi({ [`DELETE ${BASE}/rules/:id`]: { networkError: true } });
  byText(deleteModal(), 'button', 'Confirm delete').element.click();
  await flush();
  assert.equal(toast().message, 'Network error');
  assert.equal(byText(deleteModal(), 'button', 'Confirm delete').disabled, false);
});

// ---- bulk ----

test('select-all and row checkboxes drive the Bulk Channels button; reloads prune stale selections', async () => {
  await mountAlerts();
  assert.equal(btn('Bulk Channels'), undefined);
  await wrap(wrapper.get('input[aria-label="Select all rules"]').element).setValue(true);
  assert.match(btn('Bulk Channels').text(), /\(3\)/);
  await wrap(wrapper.get('input[aria-label="Select rule Legacy"]').element).setValue(false);
  assert.match(btn('Bulk Channels').text(), /\(2\)/);
  api.restore();
  api = mockApi({ [`GET ${BASE}/rules`]: { body: rules().slice(0, 1) } });
  await btn('Refresh').trigger('click');
  await flush();
  assert.match(btn('Bulk Channels').text(), /\(1\)/, 'rules that no longer exist leave the selection');
  assert.equal(wrapper.get('input[aria-label="Select all rules"]').element.checked, true);
  await wrap(wrapper.get('input[aria-label="Select all rules"]').element).setValue(false);
  assert.equal(btn('Bulk Channels'), undefined);
});

test('bulk update POSTs the selected ids and channels as JSON, then clears the selection and reloads', async () => {
  const g = gate();
  await mountAlerts({ [`POST ${BASE}/rules/bulk-channels`]: held(g, { body: {} }) });
  await wrap(wrapper.get('input[aria-label="Select rule Crash alert"]').element).setValue(true);
  await wrap(wrapper.get('input[aria-label="Select rule Legacy"]').element).setValue(true);
  await btn('Bulk Channels').trigger('click');
  await flush();
  assert.match(bulkModal().textContent, /2 selected alerts/);
  await channel('Slack').setValue(true);
  await channel('Telegram').setValue(true);
  const update = byText(bulkModal(), 'button', 'Update All');
  update.element.click();
  update.element.click();
  await flush(1);
  assert.equal(byText(bulkModal(), 'button', 'Saving').disabled, true);
  g.release();
  await flush();
  const posts = sent('POST', `${BASE}/rules/bulk-channels`);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].headers['content-type'], 'application/json');
  assert.deepEqual(posts[0].json, {
    rule_ids: [1, 3],
    enable_slack: true, enable_msteams: false, enable_gchat: false, enable_generic_webhook: false, enable_email: false,
    enable_ntfy: false, enable_telegram: true, enable_discord: false, enable_pushover: false,
  });
  assert.deepEqual(toast(), { title: 'Success', message: 'Updated channels for 2 rules', type: 'success' });
  assert.equal(bulkModal(), null);
  assert.equal(btn('Bulk Channels'), undefined);
  assert.equal(sent('GET', `${BASE}/rules`).length, 2);
});

test('bulk update refuses to switch every channel off, and failures keep the dialog open', async () => {
  await mountAlerts({ [`POST ${BASE}/rules/bulk-channels`]: { status: 403, body: { error: 'bulk not allowed' } } });
  await wrap(wrapper.get('input[aria-label="Select rule Crash alert"]').element).setValue(true);
  await btn('Bulk Channels').trigger('click');
  await flush();
  byText(bulkModal(), 'button', 'Update All').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'Select at least one delivery method.', type: 'error' });
  assert.equal(sent('POST', `${BASE}/rules/bulk-channels`).length, 0, 'a rule must keep at least one channel');

  await channel('Email').setValue(true);
  byText(bulkModal(), 'button', 'Update All').element.click();
  await flush();
  assert.equal(toast().message, 'bulk not allowed');
  assert.ok(bulkModal());
  assert.match(btn('Bulk Channels').text(), /\(1\)/, 'selection is kept for a retry');

  api.restore();
  api = mockApi({ [`POST ${BASE}/rules/bulk-channels`]: { status: 500, text: 'x' } });
  byText(bulkModal(), 'button', 'Update All').element.click();
  await flush();
  assert.equal(toast().message, 'Failed to bulk update channels');

  api.restore();
  api = mockApi({ [`POST ${BASE}/rules/bulk-channels`]: { networkError: true } });
  byText(bulkModal(), 'button', 'Update All').element.click();
  await flush();
  assert.equal(toast().message, 'Network error');
});

test('the bulk dialog closes with Cancel, Escape and a backdrop press without sending', async () => {
  await mountAlerts();
  await wrap(wrapper.get('input[aria-label="Select rule Crash alert"]').element).setValue(true);
  await btn('Bulk Channels').trigger('click');
  await flush();
  await byText(bulkModal(), 'button', 'Cancel').trigger('click');
  assert.equal(bulkModal(), null);
  await btn('Bulk Channels').trigger('click');
  await flush();
  key(bulkModal(), 'Escape');
  await flush();
  assert.equal(bulkModal(), null);
  await btn('Bulk Channels').trigger('click');
  await flush();
  bulkModal().parentElement.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush();
  assert.equal(bulkModal(), null);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});

// ---- rule editor ----

test('the new-rule editor starts with sensible defaults and focuses inside the dialog', async () => {
  await mountAlerts();
  await openCreate();
  assert.match(editor().textContent, /New Alert Rule/);
  assert.equal(f('rule-name').element.value, '');
  assert.equal(f('rule-pattern').element.value, '.*');
  assert.equal(f('rule-cooldown').element.value, '300');
  assert.match(editor().querySelector('.premium-toggle').textContent, /ON/);
  assert.ok(editor().contains(document.activeElement));
  assert.equal(document.body.querySelector('#rule-exit-filter'), null, 'exit-code filter only matters for die events');
  await chip('Container Die').setValue(true);
  assert.ok(document.body.querySelector('#rule-exit-filter'));
});

const invalid = [
  ['no name', async () => {}, 'Rule name is required.'],
  ['blank name', async () => { await f('rule-name').setValue('   '); }, 'Rule name is required.'],
  ['no pattern', async () => { await f('rule-name').setValue('r'); await f('rule-pattern').setValue('  '); }, 'Container pattern is required.'],
  ['no destination', async () => { await f('rule-name').setValue('r'); await chip('Container Die').setValue(true); }, 'Select at least one delivery method.'],
  ['no trigger', async () => { await f('rule-name').setValue('r'); await channel('Slack').setValue(true); }, 'Select at least one Docker event or provide a log pattern.'],
  ['memory above 100% for a percent threshold', async () => { await validRule(); await f('rule-mem-threshold').setValue('150'); await wrap(document.body.querySelector('select[aria-label="Memory threshold unit"]')).setValue('percent'); }, 'A memory threshold in % cannot be above 100.'],
  ['negative memory', async () => { await validRule(); await f('rule-mem-threshold').setValue('-1'); }, 'Memory threshold must not be negative.'],
  ['disk above 100', async () => { await validRule(); await f('rule-storage-threshold').setValue('101'); }, 'Disk threshold must be between 0 and 100%.'],
];
for (const [label, setup, message] of invalid) {
  test(`rule validation: ${label}`, async () => {
    await mountAlerts({ [`POST ${BASE}/rules`]: { status: 201, body: {} } });
    await openCreate();
    await setup();
    await submit();
    assert.equal(formError(), message);
    assert.equal(document.body.querySelector('.form-error').getAttribute('role'), 'alert');
    assert.equal(sent('POST', `${BASE}/rules`).length, 0);
    assert.equal(byText(editor(), 'button', 'Create Rule').disabled, false);
  });
}

test('a log pattern alone is a valid trigger, and the error clears once the form is valid', async () => {
  await mountAlerts({ [`POST ${BASE}/rules`]: { status: 201, body: {} } });
  await openCreate();
  await f('rule-name').setValue('Logs');
  await channel('Email').setValue(true);
  await submit();
  assert.match(formError(), /at least one Docker event or provide a log pattern/);
  await f('rule-log-pattern').setValue('(?i)panic');
  await submit();
  assert.equal(sent('POST', `${BASE}/rules`).length, 1);
  assert.equal(sent('POST', `${BASE}/rules`)[0].body.log_pattern, '(?i)panic');
});

test('creating a rule POSTs the exact form fields once, toasts, closes and reloads; double submit sends once', async () => {
  const g = gate();
  await mountAlerts({ [`POST ${BASE}/rules`]: held(g, { status: 201, body: {} }) });
  await openCreate();
  await validRule();
  await f('rule-pattern').setValue('  ^api-.*  ');
  await chip('OOM Kill').setValue(true);
  await f('rule-cpu-threshold').setValue('85.5');
  await f('rule-mem-threshold').setValue('256');
  await f('rule-storage-threshold').setValue('70');
  await f('rule-cooldown').setValue('900');
  await channel('Discord').setValue(true);
  editor().dispatchEvent(new Event('submit', { cancelable: true }));
  editor().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush(1);
  assert.equal(byText(editor(), 'button', 'Saving').disabled, true);
  assert.equal(byText(editor(), 'button', 'Cancel').disabled, true);
  key(editor(), 'Escape');
  await flush(1);
  assert.ok(editor(), 'cannot be dismissed while saving');
  g.release();
  await flush();
  const posts = sent('POST', `${BASE}/rules`);
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].body, {
    name: 'My rule',
    container_pattern: '^api-.*',
    event_types: 'die,oom',
    log_pattern: '',
    cooldown_seconds: '900',
    enable_slack: 'true',
    enable_msteams: 'false',
    enable_gchat: 'false',
    enable_generic_webhook: 'false',
    enable_email: 'false',
    metric_cpu_threshold: '85.5',
    metric_mem_threshold: '256',
    metric_mem_unit: 'mb',
    metric_storage_threshold: '70',
    exit_code_filter: 'any',
    enable_ntfy: 'false',
    enable_telegram: 'false',
    enable_discord: 'true',
    enable_pushover: 'false',
    enabled: 'true',
  });
  assert.deepEqual(toast(), { title: 'Success', message: 'Rule created', type: 'success' });
  assert.equal(editor(), null);
  assert.equal(sent('GET', `${BASE}/rules`).length, 2);
});

test('rule save failures stay in the dialog: 400, 403, fallback, network', async () => {
  await mountAlerts({ [`POST ${BASE}/rules`]: { status: 400, body: { error: 'invalid container pattern' } } });
  await openCreate();
  await validRule();
  await submit();
  assert.equal(formError(), 'invalid container pattern');
  assert.ok(editor());
  assert.equal(byText(editor(), 'button', 'Create Rule').disabled, false);
  assert.equal(sent('GET', `${BASE}/rules`).length, 1, 'no reload after a failure');

  api.restore();
  api = mockApi({ [`POST ${BASE}/rules`]: { status: 403, body: { error: 'Administrator access required' } } });
  await submit();
  assert.equal(formError(), 'Administrator access required');

  api.restore();
  api = mockApi({ [`POST ${BASE}/rules`]: { status: 502, text: 'bad gateway' } });
  await submit();
  assert.equal(formError(), 'Server returned 502');

  api.restore();
  api = mockApi({ [`POST ${BASE}/rules`]: { networkError: true } });
  await submit();
  assert.equal(formError(), 'Network error — please try again.');
});

test('a host ("system") rule defaults memory to percent until the unit is chosen by hand', async () => {
  await mountAlerts({ [`POST ${BASE}/rules`]: { status: 201, body: {} } });
  await openCreate();
  const unit = () => document.body.querySelector('select[aria-label="Memory threshold unit"]');
  assert.equal(unit().value, 'mb');
  await f('rule-pattern').setValue('system');
  assert.equal(unit().value, 'percent');
  assert.match(document.body.textContent, /Percent of the host’s memory/);
  await f('rule-pattern').setValue('web');
  assert.equal(unit().value, 'mb', 'follows the pattern while untouched');
  await wrap(unit()).setValue('percent');
  await wrap(unit()).trigger('change');
  await f('rule-pattern').setValue('system');
  await f('rule-pattern').setValue('web');
  assert.equal(unit().value, 'percent', 'a manual choice sticks');
  assert.match(document.body.textContent, /Percent of the container’s memory limit/);
});

test('the die event reveals the exit-code filter, which is sent as nonzero when chosen', async () => {
  await mountAlerts({ [`POST ${BASE}/rules`]: { status: 201, body: {} } });
  await openCreate();
  await validRule();
  await f('rule-exit-filter').setValue('nonzero');
  await submit();
  assert.equal(sent('POST', `${BASE}/rules`)[0].body.exit_code_filter, 'nonzero');
});

test('the editor section navigation scrolls to the chosen step and highlights it', async () => {
  await mountAlerts();
  await openCreate();
  const scrolled = [];
  window.HTMLElement.prototype.scrollIntoView = function scrollIntoView() { scrolled.push(this.id); };
  try {
    const step = (label) => byText(editor(), '.editor-nav-btn', label);
    assert.ok(step('Basics').classes().includes('active'));
    await step('Destinations').trigger('click');
    assert.deepEqual(scrolled, ['section-destinations']);
    assert.ok(step('Destinations').classes().includes('active'));
    assert.ok(!step('Basics').classes().includes('active'));
  } finally {
    window.HTMLElement.prototype.scrollIntoView = function scrollIntoView() {};
  }
});

test('Cancel, the close button and Escape discard the editor without saving', async () => {
  await mountAlerts();
  await openCreate();
  await f('rule-name').setValue('draft');
  await byText(editor(), 'button', 'Cancel').trigger('click');
  assert.equal(editor(), null);
  await openCreate();
  assert.equal(f('rule-name').element.value, '', 'draft is discarded');
  await wrap(editor().querySelector('.close-btn')).trigger('click');
  assert.equal(editor(), null);
  await openCreate();
  key(editor(), 'Escape');
  await flush();
  assert.equal(editor(), null);
  assert.equal(api.calls.filter((c) => c.method !== 'GET').length, 0);
});

test('editing prefills the rule, keeps unknown event tokens, and PUTs to the rule URL', async () => {
  await mountAlerts({ [`PUT ${BASE}/rules/:id`]: { body: {} } });
  await rowOf('Legacy').get('button[aria-label="Edit rule Legacy"]').trigger('click');
  await flush();
  assert.match(editor().textContent, /Edit Alert Rule/);
  assert.equal(f('rule-name').element.value, 'Legacy');
  assert.equal(chip('Container Die').element.checked, true);
  assert.equal(chip('Container Kill').element.checked, false);
  assert.equal(channel('Generic').element.checked, true);
  await f('rule-name').setValue('Legacy v2');
  await wrap(editor().querySelector('.premium-toggle input')).setValue(false);
  await submit();
  const [put] = sent('PUT', `${BASE}/rules/3`);
  assert.ok(put, 'PUT /rules/3');
  assert.equal(put.body.name, 'Legacy v2');
  assert.equal(put.body.event_types, 'die,health_status: unhealthy', 'event types without a checkbox are not dropped');
  assert.equal(put.body.enabled, 'false');
  assert.equal(put.body.enable_generic_webhook, 'true');
  assert.deepEqual(toast(), { title: 'Success', message: 'Rule updated', type: 'success' });
  assert.equal(editor(), null);
});

test('editing restores thresholds, units and the exit-code filter of the rule', async () => {
  await mountAlerts();
  await rowOf('Crash alert').get('button[aria-label="Edit rule Crash alert"]').trigger('click');
  await flush();
  assert.equal(f('rule-cpu-threshold').element.value, '80');
  assert.equal(f('rule-mem-threshold').element.value, '512');
  assert.equal(document.body.querySelector('select[aria-label="Memory threshold unit"]').value, 'mb');
  assert.equal(f('rule-exit-filter').element.value, 'nonzero');
  assert.equal(f('rule-log-pattern').element.value, '(?i)fatal');
  await byText(editor(), 'button', 'Cancel').trigger('click');
  await rowOf('Host disk').get('button[aria-label="Edit rule Host disk"]').trigger('click');
  await flush();
  assert.equal(document.body.querySelector('select[aria-label="Memory threshold unit"]').value, 'percent', 'host rules default to percent');
  assert.equal(f('rule-storage-threshold').element.value, '90');
});

test('Tab is trapped inside the editor', async () => {
  await mountAlerts();
  await openCreate();
  const focusables = [...editor().querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea')].filter((el) => el.offsetParent !== null);
  const last = focusables.at(-1);
  last.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, focusables[0]);
});

// ---- history ----

test('history loads when its tab opens and renders type, delivery, node (hub only) and details', async () => {
  sharedState.deploymentMode = 'hub';
  await mountAlerts();
  assert.equal(sent('GET', `${BASE}/history`).length, 0, 'history is not fetched until its tab is opened');
  await showHistory();
  assert.deepEqual(sent('GET', `${BASE}/history`)[0].query, { limit: '200' });
  assert.equal(tab('Alert History').get('.tab-count').text(), '3');
  const hist = wrapper.findAll('tr.audit-row');
  assert.equal(hist.length, 3);
  assert.match(hist[0].text(), /web-1/);
  assert.equal(hist[0].get('.node-chip').text(), 'node-a');
  assert.match(hist[0].get('.alert-type-badge').text(), /Event/);
  assert.ok(hist[0].get('.alert-type-badge').classes().includes('event'));
  assert.equal(hist[0].get('.delivery-channel').text(), 'slack');
  assert.equal(hist[0].get('.time-part').text(), '10:30');
  assert.equal(hist[1].get('.date-part').text(), '—');
  assert.equal(hist[1].get('.rule-ref').text(), '—');
  assert.ok(hist[1].get('.delivery-msg').classes().includes('suppressed'));
  assert.equal(hist[2].get('.alert-type-badge').text().trim(), 'weird', 'unknown types show their raw name');
  assert.equal(wrapper.find('.audit-table').exists(), true);
});

test('the node chip is hidden outside hub mode', async () => {
  await mountAlerts();
  await showHistory();
  assert.equal(wrapper.find('.node-chip').exists(), false);
});

test('history search filters by container, rule, node and details', async () => {
  sharedState.deploymentMode = 'hub';
  await mountAlerts();
  await showHistory();
  const search = wrapper.get('input[aria-label="Filter alert history"]');
  const count = () => wrapper.findAll('tr.audit-row').length;
  await search.setValue('WEB-1');
  assert.equal(count(), 1);
  await search.setValue('host disk');
  assert.equal(count(), 1);
  await search.setValue('node-a');
  assert.equal(count(), 1);
  await search.setValue('95%');
  assert.equal(count(), 1);
  await search.setValue('nothing matches');
  assert.equal(count(), 0);
  assert.match(wrapper.text(), /No Alert History/);
  await search.setValue('');
  assert.equal(count(), 3);
});

test('history shows loading, empty and error states with Refresh', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ [`GET ${BASE}/rules`]: { body: rules() }, [`GET ${BASE}/history`]: held(g, { body: [] }) });
  wrapper = mount(AlertsManager, { attachTo: document.body });
  await flush();
  await tab('Alert History').trigger('click');
  await flush(1);
  assert.match(wrapper.get('[role="status"]').text(), /Loading alert history/);
  g.release();
  await flush();
  assert.match(wrapper.get('.empty-title').text(), /No Alert History/);

  api.restore();
  api = mockApi({ [`GET ${BASE}/history`]: { status: 403, body: { error: 'history is restricted' } } });
  await btn('Refresh').trigger('click');
  await flush();
  assert.equal(wrapper.get('.empty-title').text(), 'Could not load alert history');
  assert.equal(wrapper.get('.empty-text').text(), 'history is restricted');

  api.restore();
  api = mockApi({ [`GET ${BASE}/history`]: { status: 500, text: 'x' } });
  await btn('Refresh').trigger('click');
  await flush();
  assert.equal(wrapper.get('.empty-text').text(), 'Failed to load alert history');

  api.restore();
  api = mockApi({ [`GET ${BASE}/history`]: { networkError: true } });
  await btn('Refresh').trigger('click');
  await flush();
  assert.equal(wrapper.get('.empty-text').text(), 'Network error loading history');

  api.restore();
  api = mockApi({ [`GET ${BASE}/history`]: { body: historyRows() } });
  await btn('Refresh').trigger('click');
  await flush();
  assert.equal(wrapper.findAll('tr.audit-row').length, 3);
});

test('the details dialog shows the entry, the delivery colouring, and the feature slot content', async () => {
  await mountAlerts();
  await showHistory();
  await wrapper.findAll('tr.audit-row')[2].get('button[aria-label="View full details"]').trigger('click');
  await flush();
  assert.match(detailsModal().textContent, /Host disk/);
  assert.match(detailsModal().textContent, /system/);
  assert.equal(detailsModal().querySelector('textarea').value, 'disk 95%');
  assert.ok(detailsModal().querySelector('.text-error'), 'a failed delivery is coloured as an error');
  assert.match(detailsModal().textContent, /Channel: email/);
  assert.match(detailsModal().querySelector('.detail-slot').textContent, /slot sees system/);
  await byText(detailsModal(), 'button', 'Close').trigger('click');
  assert.equal(detailsModal(), null);
  await wrapper.findAll('tr.audit-row')[0].get('button[aria-label="View full details"]').trigger('click');
  await flush();
  key(detailsModal(), 'Escape');
  await flush();
  assert.equal(detailsModal(), null);
  await wrapper.findAll('tr.audit-row')[1].get('button[aria-label="View full details"]').trigger('click');
  await flush();
  assert.match(detailsModal().textContent, /suppressed: silence/);
  detailsModal().parentElement.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush();
  assert.equal(detailsModal(), null);
});

test('Clear All is disabled with no history, asks for confirmation, and DELETEs once', async () => {
  const g = gate();
  await mountAlerts({ [`DELETE ${BASE}/history`]: held(g, { status: 204 }) });
  await showHistory();
  await byText(wrapper.element, 'button', 'Clear All').trigger('click');
  await flush();
  assert.ok(clearModal());
  assert.equal(document.activeElement, byText(clearModal(), 'button', 'Cancel').element);
  await byText(clearModal(), 'button', 'Cancel').trigger('click');
  assert.equal(clearModal(), null);
  await byText(wrapper.element, 'button', 'Clear All').trigger('click');
  await flush();
  key(clearModal(), 'Escape');
  await flush();
  assert.equal(clearModal(), null);
  await byText(wrapper.element, 'button', 'Clear All').trigger('click');
  await flush();
  clearModal().parentElement.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush();
  assert.equal(clearModal(), null);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0, 'cancel => nothing deleted');

  await byText(wrapper.element, 'button', 'Clear All').trigger('click');
  await flush();
  const confirm = byText(clearModal(), 'button', 'Confirm clear');
  confirm.element.click();
  confirm.element.click();
  await flush(1);
  assert.equal(byText(clearModal(), 'button', 'Clearing').disabled, true);
  g.release();
  await flush();
  assert.equal(sent('DELETE', `${BASE}/history`).length, 1);
  assert.deepEqual(toast(), { title: 'Success', message: 'Alert history cleared', type: 'success' });
  assert.equal(clearModal(), null);
  assert.equal(wrapper.findAll('tr.audit-row').length, 0);
  assert.equal(byText(wrapper.element, 'button', 'Clear All').disabled, true, 'nothing left to clear');
});

test('clear-history failures are toasted and keep the history: 403, fallback and network', async () => {
  await mountAlerts({ [`DELETE ${BASE}/history`]: { status: 403, body: { error: 'cannot clear' } } });
  await showHistory();
  await byText(wrapper.element, 'button', 'Clear All').trigger('click');
  await flush();
  byText(clearModal(), 'button', 'Confirm clear').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'cannot clear', type: 'error' });
  assert.equal(wrapper.findAll('tr.audit-row').length, 3);
  assert.ok(clearModal());

  api.restore();
  api = mockApi({ [`DELETE ${BASE}/history`]: { status: 500, text: 'x' } });
  byText(clearModal(), 'button', 'Confirm clear').element.click();
  await flush();
  assert.equal(toast().message, 'Failed to clear alert history');

  api.restore();
  api = mockApi({ [`DELETE ${BASE}/history`]: { networkError: true } });
  byText(clearModal(), 'button', 'Confirm clear').element.click();
  await flush();
  assert.equal(toast().message, 'Network error while clearing alert history');
});

// ---- feature tabs ----

test('features can add tabs; tabs honour their visibility rule and render only when active', async () => {
  await mountAlerts();
  assert.ok(tab('Incidents'));
  assert.ok(tab('Admin Only Tab'));
  assert.equal(wrapper.find('.incidents-tab').exists(), false);
  await tab('Incidents').trigger('click');
  assert.equal(wrapper.get('.incidents-tab').text(), 'incidents here');
  assert.equal(tab('Incidents').attributes('aria-selected'), 'true');
  assert.equal(tab('Active Rules').attributes('aria-selected'), 'false');
  assert.equal(wrapper.find('table').exists(), false, 'the rules table is hidden on another tab');
  await tab('Active Rules').trigger('click');
  assert.equal(wrapper.find('.incidents-tab').exists(), false);
  wrapper.unmount();
  wrapper = null;
  api.restore();

  await mountAlerts({}, { id: 9, username: 'viewer', is_admin: false });
  assert.ok(tab('Incidents'));
  assert.equal(tab('Admin Only Tab'), undefined, 'a tab hidden by its predicate is not offered');
});

test('responses arriving after unmount are ignored', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ [`GET ${BASE}/rules`]: held(g, { body: rules() }) });
  wrapper = mount(AlertsManager, { attachTo: document.body });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});
