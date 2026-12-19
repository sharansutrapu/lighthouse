import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { admin, signIn, resetSession, byText, key, wrap, gate, held, installRegistry } from './_helpers.js';

installRegistry({});
const { default: AlertsManager } = await import('../../../src/components/AlertsManager.vue');

const BASE = '/api/admin/alerts';
const ALL_EVENTS = [
  'die', 'oom', 'health_status', 'restart', 'kill', 'stop', 'audit', 'auth_failed', 'vulnerability_found',
  'image_pull_error', 'gitops_success', 'gitops_failed', 'deployment_failed', 'backup_success', 'backup_failed', 'node_offline',
];
const EVENT_LABELS = [
  'Container Die', 'OOM Kill', 'Health Status', 'Container Restart', 'Container Kill', 'Container Stop', 'System Audit', 'Auth Failed',
  'Vulnerability Found', 'Image Pull Error', 'GitOps Sync Success', 'GitOps Sync Failed', 'Deployment Failed', 'Backup Success', 'Backup Failed', 'Node Offline',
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

async function mountAlerts(routes = {}) {
  signIn(admin);
  api = mockApi({
    [`GET ${BASE}/rules`]: { body: [{ id: 9, name: 'Bare rule', container_pattern: '.*', enable_email: true, enabled: true }] },
    [`GET ${BASE}/history`]: { body: [] },
    ...routes,
  });
  wrapper = mount(AlertsManager, { attachTo: document.body });
  await flush();
}
const btn = (text) => byText(wrapper.element, 'button', text);
const tab = (label) => byText(wrapper.element, '[role="tab"]', label);
const editor = () => document.body.querySelector('[aria-labelledby="alert-editor-title"]');
const bulkModal = () => document.body.querySelector('[aria-labelledby="alert-bulk-title"]');
const detailsModal = () => document.body.querySelector('[aria-labelledby="alert-details-title"]');
const clearModal = () => document.body.querySelector('[aria-labelledby="alert-clear-title"]');
const deleteModal = () => document.body.querySelector('[aria-labelledby="alert-delete-title"]');
const f = (id) => wrap(document.body.querySelector(`#${id}`));
const chip = (label) => wrap(byText(document.body, 'label.choice-chip', label).element.querySelector('input'));
const channel = (label, root = document.body) => wrap(byText(root, 'label.check-pill', label).element.querySelector('input'));
const sent = (method, path) => api.callsTo(method, path);
const openCreate = async () => {
  wrapper.vm.openCreateModal();
  await flush();
};

test('every Docker event checkbox is serialized and every channel toggle is sent', async () => {
  await mountAlerts({ [`POST ${BASE}/rules`]: { status: 201, body: {} } });
  await openCreate();
  await f('rule-name').setValue('Everything');
  for (const label of EVENT_LABELS) await chip(label).setValue(true);
  for (const label of ['Slack', 'MS Teams', 'GChat', 'Generic']) {
    await channel(label).setValue(true);
  }
  editor().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
  const [post] = sent('POST', `${BASE}/rules`);
  assert.deepEqual(new Set(post.body.event_types.split(',')), new Set(ALL_EVENTS));
  assert.equal(post.body.enable_slack, 'true');
  assert.equal(post.body.enable_msteams, 'true');
  assert.equal(post.body.enable_gchat, 'true');
  assert.equal(post.body.enable_generic_webhook, 'true');
});

test('only the toggled events are sent when some are switched off again', async () => {
  await mountAlerts({ [`POST ${BASE}/rules`]: { status: 201, body: {} } });
  await openCreate();
  await f('rule-name').setValue('Few');
  await chip('Node Offline').setValue(true);
  await chip('Backup Failed').setValue(true);
  await chip('Backup Failed').setValue(false);
  await channel('Slack').setValue(true);
  editor().dispatchEvent(new Event('submit', { cancelable: true }));
  await flush();
  assert.equal(sent('POST', `${BASE}/rules`)[0].body.event_types, 'node_offline');
});

test('bulk dialog sends the Teams, Google Chat and generic webhook switches', async () => {
  await mountAlerts({ [`POST ${BASE}/rules/bulk-channels`]: { body: {} } });
  await wrap(wrapper.get('input[aria-label="Select rule Bare rule"]').element).setValue(true);
  await btn('Bulk Channels').trigger('click');
  await flush();
  for (const label of ['MS Teams', 'GChat', 'Generic']) {
    await channel(label, bulkModal()).setValue(true);
  }
  byText(bulkModal(), 'button', 'Update All').element.click();
  await flush();
  const [post] = sent('POST', `${BASE}/rules/bulk-channels`);
  assert.equal(post.json.enable_msteams, true);
  assert.equal(post.json.enable_gchat, true);
  assert.equal(post.json.enable_generic_webhook, true);
  assert.equal(post.json.enable_slack, false);
});

test('a rule without cooldown or event types shows the default 5m and edits with a 300 s cooldown', async () => {
  await mountAlerts();
  assert.match(wrapper.get('.cooldown-badge').text(), /5m/);
  await wrapper.get('button[aria-label="Edit rule Bare rule"]').trigger('click');
  await flush();
  assert.equal(f('rule-cooldown').element.value, '300');
  assert.equal(f('rule-pattern').element.value, '.*');
});

test('scrolling the editor body highlights the section nearest the top', async () => {
  await mountAlerts();
  await openCreate();
  const body = editor().querySelector('.editor-body');
  const sections = [...editor().querySelectorAll('[id^="section-"]')];
  assert.ok(sections.length >= 3);
  sections.forEach((el, i) => Object.defineProperty(el, 'offsetTop', { configurable: true, value: i * 500 }));
  const navs = () => [...editor().querySelectorAll('.editor-nav-btn')];
  const activeIndex = () => navs().findIndex((n) => n.classList.contains('active'));

  body.scrollTop = 700;
  body.dispatchEvent(new Event('scroll'));
  await flush(1);
  assert.equal(activeIndex(), 1);

  body.scrollTop = 0;
  body.dispatchEvent(new Event('scroll'));
  await flush(1);
  assert.equal(activeIndex(), 0);

  sections.forEach((el) => Object.defineProperty(el, 'offsetTop', { configurable: true, value: 10000 }));
  body.scrollTop = 0;
  body.dispatchEvent(new Event('scroll'));
  await flush(1);
  assert.equal(activeIndex(), 0, 'nothing has scrolled past the top: the step does not change');
});

test('the details dialog: pending delivery, success colouring, no-channel failure and the × button', async () => {
  await mountAlerts({
    [`GET ${BASE}/history`]: {
      body: [
        { id: 1, timestamp: '2024-03-05T10:30:00', rule_name: 'r', container_name: 'a', alert_type: 'event', details: 'no status yet' },
        { id: 2, timestamp: '2024-03-05T10:31:00', rule_name: 'r', container_name: 'b', alert_type: 'event', delivery_status: 'Success', delivery_channel: 'slack', details: 'ok' },
        { id: 3, timestamp: '2024-03-05T10:32:00', rule_name: 'r', container_name: 'c', alert_type: 'event', delivery_status: 'No Channels configured', details: 'nowhere' },
      ],
    },
  });
  await tab('Alert History').trigger('click');
  await flush();
  const rows = wrapper.findAll('tr.audit-row');
  assert.equal(rows.length, 3);
  assert.match(rows[0].text(), /Pending/);
  assert.equal(rows[0].find('.delivery-channel').exists(), false);

  await rows[0].get('button[aria-label="View full details"]').trigger('click');
  await flush();
  assert.match(detailsModal().textContent, /Status: Pending/);
  assert.match(detailsModal().textContent, /Channel: None/);
  assert.equal(detailsModal().querySelector('.text-error'), null);
  assert.equal(detailsModal().querySelector('.text-success'), null);
  detailsModal().querySelector('button.close-btn').click();
  await flush();
  assert.equal(detailsModal(), null);

  await rows[1].get('button[aria-label="View full details"]').trigger('click');
  await flush();
  assert.ok(detailsModal().querySelector('.text-success'));
  assert.equal(detailsModal().querySelector('.text-error'), null);
  detailsModal().querySelector('button.close-btn').click();
  await flush();

  await rows[2].get('button[aria-label="View full details"]').trigger('click');
  await flush();
  assert.ok(detailsModal().querySelector('.text-error'));
});

test('switching to the history tab twice keeps only the newest history response; a non-array answer is empty', async () => {
  const first = gate();
  const second = gate();
  let calls = 0;
  await mountAlerts({
    [`GET ${BASE}/history`]: () => {
      calls += 1;
      return calls === 1 ? held(first, { body: [{ id: 1, container_name: 'stale-one', alert_type: 'event', details: 'x' }] })() : held(second, { body: { not: 'an array' } })();
    },
  });
  await tab('Alert History').trigger('click');
  await tab('Active Rules').trigger('click');
  await tab('Alert History').trigger('click');
  await flush(1);
  second.release();
  await flush();
  first.release();
  await flush();
  assert.equal(calls, 2);
  assert.equal(wrapper.findAll('tr.audit-row').length, 0, 'the older response never overwrites the newer one');
  assert.match(wrapper.get('.empty-title').text(), /No Alert History/);
});

test('a stale history failure after a newer load is ignored', async () => {
  const first = gate();
  let calls = 0;
  await mountAlerts({
    [`GET ${BASE}/history`]: () => {
      calls += 1;
      return calls === 1 ? held(first, { networkError: true })() : { body: [{ id: 5, container_name: 'fresh', alert_type: 'event', details: 'ok' }] };
    },
  });
  await tab('Alert History').trigger('click');
  await tab('Active Rules').trigger('click');
  await tab('Alert History').trigger('click');
  await flush();
  first.release();
  await flush();
  assert.equal(wrapper.findAll('tr.audit-row').length, 1);
  assert.equal(wrapper.find('.empty-title').exists() && /Could not load/.test(wrapper.get('.empty-title').text()), false);
});

test('Escape cannot dismiss the clear-history dialog while the request is running', async () => {
  const g = gate();
  await mountAlerts({
    [`GET ${BASE}/history`]: { body: [{ id: 1, container_name: 'a', alert_type: 'event', details: 'x' }] },
    [`DELETE ${BASE}/history`]: held(g, { status: 204 }),
  });
  await tab('Alert History').trigger('click');
  await flush();
  await byText(wrapper.element, 'button', 'Clear All').trigger('click');
  await flush();
  byText(clearModal(), 'button', 'Confirm clear').element.click();
  await flush(1);
  key(clearModal(), 'Escape');
  clearModal()?.parentElement.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush(1);
  assert.ok(clearModal(), 'still open mid-request');
  g.release();
  await flush();
  assert.equal(clearModal(), null);
});

test('the bulk dialog cannot be dismissed while saving and the delete dialog ignores a backdrop press mid-request', async () => {
  const g = gate();
  const d = gate();
  await mountAlerts({
    [`POST ${BASE}/rules/bulk-channels`]: held(g, { body: {} }),
    [`DELETE ${BASE}/rules/:id`]: held(d, { status: 204 }),
  });
  await wrap(wrapper.get('input[aria-label="Select rule Bare rule"]').element).setValue(true);
  await btn('Bulk Channels').trigger('click');
  await flush();
  await channel('Slack', bulkModal()).setValue(true);
  byText(bulkModal(), 'button', 'Update All').element.click();
  await flush(1);
  key(bulkModal(), 'Escape');
  await flush(1);
  assert.ok(bulkModal());
  g.release();
  await flush();
  assert.equal(bulkModal(), null);

  await wrapper.get('button[aria-label="Delete rule Bare rule"]').trigger('click');
  await flush();
  byText(deleteModal(), 'button', 'Confirm delete').element.click();
  await flush(1);
  deleteModal().parentElement.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush(1);
  assert.ok(deleteModal());
  d.release();
  await flush();
  assert.equal(deleteModal(), null);
});
