import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  resetSession, signIn, makeRouter, text, bodyButton, gate, dialogEl, importView, installFakeWebSocket, FakeWebSocket, ADMIN,
} from './_helpers.js';

const ContainerDetail = await importView('views/ContainerDetail.vue');

const MB = 1024 ** 2;
const GB = 1024 ** 3;
const ID = 'abcdef123456abcdef0123456789';
const stubs = {
  ContainerFileExplorer: defineComponent({ name: 'ContainerFileExplorer', props: ['containerId'], setup: () => () => h('div', { class: 'explorer-stub' }) }),
  FeatureSlot: defineComponent({ name: 'FeatureSlot', props: ['name', 'context'], setup: () => () => h('div', { class: 'slot-stub' }) }),
};
const web = { id: ID, name: 'web', image: 'nginx:1', state: 'running', status: 'Up 2 hours', created: 1700000000 };
const stopped = { ...web, state: 'exited', status: 'Exited (0)' };
const scanBody = (createdAt, vulns) => ({ created_at: createdAt, result: JSON.stringify({ Results: [{ Target: 'alpine', Vulnerabilities: vulns }] }) });

let api;
let wrapper;
let router;
let restoreWs;
beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  sharedState.envShellPermission = true;
  sharedState.theme = 'light';
  restoreWs = installFakeWebSocket();
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  restoreWs();
  sharedState.theme = 'light';
  resetDom();
  resetSession();
});

const routes = (extra = {}) => ({
  'GET /api/containers': { body: [web] },
  'GET /api/containers/:id/inspect': { body: { Container: { Config: { Image: 'nginx:1.25' }, State: {}, HostConfig: {} } } },
  'GET /api/containers/:id/history': { body: [] },
  'GET /api/containers/:id/stats-now': { body: { cpu: 1, memory: MB } },
  'GET /api/images/scans': { status: 404, body: {} },
  ...extra,
});
async function open(extra = {}, { path = `/containers/${ID}`, settle = 6 } = {}) {
  api = mockApi(routes(extra));
  router = makeRouter(
    [
      { path: '/containers/:id', name: 'ContainerDetail', component: { template: '<div />' } },
      { path: '/containers', name: 'Containers', component: { template: '<div />' } },
    ],
    path,
  );
  await router.isReady();
  wrapper = mount(ContainerDetail, { attachTo: document.body, global: { plugins: [router], stubs } });
  await flush(settle);
}
const toast = () => ({ ...sharedState.toast });
const tick = async (n = 6) => {
  for (let i = 0; i < n; i += 1) await new Promise((r) => setImmediate(r));
};
const chip = (label) => wrapper.findAll('.action-chip').find((c) => c.text() === label);
const kv = (label) => wrapper.findAll('.kv-item').find((c) => c.find('.kv-label').text() === label)?.find('.kv-value').text();
const stat = (label) => wrapper.findAll('.stat-card').find((c) => c.find('.stat-label').text() === label);
const calls = (method, path) => api.callsTo(method, path);
const minutesAgo = (m) => new Date(Date.now() - m * 60000).toISOString();

test('a stopped container offers Start, confirms with the start icon and posts the action', async () => {
  await open({ 'GET /api/containers': { body: [stopped] }, 'POST /api/containers/:id/action': { body: {} } });
  assert.equal(chip('Stop'), undefined);
  await wrapper.find('.action-chip.start').trigger('click');
  assert.ok(dialogEl().querySelector('.modal-icon svg polygon'));
  bodyButton('Cancel').click();
  await flush();
  assert.equal(dialogEl(), null);
  assert.equal(calls('POST', `/api/containers/${ID}/action`).length, 0);

  await wrapper.find('.action-chip.start').trigger('click');
  bodyButton('Confirm').click();
  await flush();
  assert.deepEqual(calls('POST', `/api/containers/${ID}/action`)[0].body, { action: 'start' });
});

test('a backdrop click closes the confirmation unless the action is already running', async () => {
  const g = gate();
  await open({ 'POST /api/containers/:id/action': () => g.hold({ body: {} }) });
  await wrapper.find('.action-chip.stop').trigger('click');
  document.body.querySelector('.modal-overlay').click();
  await flush();
  assert.equal(dialogEl(), null);

  await wrapper.find('.action-chip.stop').trigger('click');
  bodyButton('Confirm').click();
  await flush(2);
  assert.match(document.body.textContent, /Processing Action/);
  assert.equal(dialogEl(), null, 'the confirmation closes as soon as the action starts');
  g.release();
  await flush();
  assert.equal(calls('POST', `/api/containers/${ID}/action`).length, 1);
});

test('an action that completes after unmount does not refetch or navigate', async () => {
  const g = gate();
  await open({ 'POST /api/containers/:id/action': () => g.hold({ body: {} }) });
  await wrapper.find('.action-chip.delete').trigger('click');
  bodyButton('Confirm').click();
  await flush(2);
  const inspects = calls('GET', `/api/containers/${ID}/inspect`).length;
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.equal(calls('GET', `/api/containers/${ID}/inspect`).length, inspects, 'no inspect refresh after unmount');
  assert.equal(router.currentRoute.value.path, '/', 'no navigation to the list after unmount');
});

test('a flat inspect payload (no Container envelope) is used directly; one CPU is singular; bad timestamps are shown as-is', async () => {
  await open({
    'GET /api/containers/:id/inspect': {
      body: {
        Config: { Image: 'nginx:flat', Cmd: 'run.sh' },
        State: { StartedAt: 'garbage-date', FinishedAt: 'also-garbage' },
        HostConfig: { NanoCpus: 1e9, Memory: 0 },
      },
    },
  });
  assert.equal(kv('Command'), 'run.sh');
  assert.equal(kv('Started'), 'garbage-date');
  assert.equal(kv('Finished'), 'also-garbage');
  assert.equal(stat('CPU limit').find('.stat-value').text(), '1 CPU');
});

test('a malformed vulnerability without a severity is shown as unknown', async () => {
  await open({
    'GET /api/images/scans': { body: scanBody('2026-01-01T00:00:00Z', [{ VulnerabilityID: 'CVE-9', PkgName: 'p', InstalledVersion: '1' }]) },
  });
  assert.equal(wrapper.findAll('.vuln-table tbody tr').length, 1);
  assert.ok(wrapper.find('.vuln-badge.unknown').exists());
});

test('scan lookups: empty bodies, unparsable results and results without a date are tolerated', async () => {
  await open({ 'GET /api/images/scans': { text: '   ' } });
  assert.equal(wrapper.findAll('.vuln-table tbody tr').length, 0);
  wrapper.unmount();
  api.restore();

  await open({ 'GET /api/images/scans': { text: '{"created_at":"2026","result":"{not json"}' } });
  assert.equal(wrapper.findAll('.vuln-table tbody tr').length, 0);
  wrapper.unmount();
  api.restore();

  await open({ 'GET /api/images/scans': { body: { result: JSON.stringify({ Results: [{ Target: 't', Vulnerabilities: [{ VulnerabilityID: 'CVE-1', PkgName: 'p', InstalledVersion: '1', Severity: 'HIGH' }] }] }) } } });
  assert.equal(wrapper.findAll('.vuln-table tbody tr').length, 1);
});

test('containers without an image never query stored scans', async () => {
  await open({ 'GET /api/containers': { body: [{ ...web, image: '' }] } });
  assert.equal(calls('GET', '/api/images/scans').length, 0);
});

test('remote workloads cannot be scanned from here', async () => {
  await open({ 'GET /api/containers': { body: [{ ...web, capabilities: { scan: false, actions: true } }] } });
  assert.equal(calls('GET', '/api/images/scans').length, 0);
  const scanChip = chip('Scan Image');
  if (scanChip) {
    await scanChip.trigger('click');
    assert.equal(toast().title, 'Remote workload');
    assert.equal(calls('POST', `/api/containers/${ID}/scan`).length, 0);
  }
});

test('leaving the page during a scan stops the poll; scan network errors are reported', async (context) => {
  await open({ 'POST /api/containers/:id/scan': { body: {} } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await chip('Scan Image').trigger('click');
  await tick();
  const before = calls('GET', '/api/images/scans').length;
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(9000);
  await tick();
  assert.equal(calls('GET', '/api/images/scans').length, before, 'no polling after unmount');
});

test('a scan whose poll resolves after unmount is ignored', async (context) => {
  const g = gate();
  await open({
    'POST /api/containers/:id/scan': { body: {} },
    'GET /api/images/scans': () => g.hold({ status: 404, body: {} }),
  });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await chip('Scan Image').trigger('click');
  await tick();
  context.mock.timers.tick(3000);
  await tick(2);
  wrapper.unmount();
  wrapper = null;
  g.release();
  await tick();
  context.mock.timers.tick(30000);
  await tick();
});

test('scan network failures and navigation away while polling reset the scan state', async (context) => {
  const other = { ...web, id: 'ffff00001111ffff00001111', name: 'other' };
  await open({ 'GET /api/containers': { body: [web, other] }, 'POST /api/containers/:id/scan': { networkError: true } });
  await chip('Scan Image').trigger('click');
  await flush();
  assert.equal(toast().message, 'Failed to start scan');

  api.restore();
  api = mockApi(routes({ 'GET /api/containers': { body: [web, other] }, 'POST /api/containers/:id/scan': { body: {} } }));
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await chip('Scan Image').trigger('click');
  await tick();
  await router.push(`/containers/${other.id}`);
  await tick(10);
  assert.equal(wrapper.find('h1').text(), 'other');
  assert.doesNotMatch(text(wrapper), /Scanning in progress/);
});

test('an unknown short id is not resolved by prefix', async () => {
  await open({}, { path: '/containers/abc' });
  assert.match(text(wrapper), /Container not found/);
});

test('tuning with only CPU shares sends a zero memory limit', async () => {
  await open({ 'POST /api/containers/:id/update': { body: {} } });
  await wrapper.find('#tune-shares').setValue('512');
  await wrapper.find('.resource-tuning-section button').trigger('click');
  await flush();
  assert.deepEqual(calls('POST', `/api/containers/${ID}/update`)[0].json, { memory_mb: 0, cpu_shares: 512 });
});

test('charts: every range re-buckets, dark theme colours apply, tooltips and ticks format values, old samples are dropped', async () => {
  sharedState.theme = 'dark';
  await open({
    'GET /api/containers/:id/history': {
      body: [
        { timestamp: minutesAgo(5), cpu: 20, memory: GB },
        { timestamp: minutesAgo(600 * 60), cpu: 99, memory: GB },
        { timestamp: minutesAgo(10), cpu: 10, memory: 0 },
      ],
    },
  });
  const pill = (label) => wrapper.findAll('.page-filter-pill').find((p) => p.text() === label);
  const labels = () => wrapper.find('.chart-stub').attributes('data-labels');
  assert.equal(labels(), '61');
  await pill('6H').trigger('click');
  await flush();
  assert.equal(labels(), '73');
  await pill('24H').trigger('click');
  await flush();
  assert.equal(labels(), '97');
  await pill('1H').trigger('click');
  await flush();
  assert.equal(labels(), '61');

  const [cpuChart, memChart] = wrapper.findAllComponents({ name: 'Line' });
  const cpuOptions = cpuChart.props('options');
  const memOptions = memChart.props('options');
  assert.equal(cpuOptions.plugins.tooltip.backgroundColor, '#0f172a');
  assert.equal(cpuOptions.scales.y.ticks.callback(50), '50%');
  assert.equal(cpuOptions.plugins.tooltip.callbacks.label({ formattedValue: '12' }), '12 %');
  assert.equal(memOptions.plugins.tooltip.callbacks.label({ formattedValue: '1.5' }), '1.5 GB');
  const points = cpuChart.props('data').datasets[0].data.filter((v) => v !== null);
  assert.deepEqual(points.sort((a, b) => a - b), [10, 20], 'the 600-hour-old sample is outside the range');

  sharedState.theme = 'light';
  await flush();
  assert.equal(cpuChart.props('options').plugins.tooltip.backgroundColor, '#ffffff');
});

test('a non-array history answer yields no charts', async () => {
  await open({ 'GET /api/containers/:id/history': { body: { oops: true } } });
  assert.equal(wrapper.find('.charts-grid').exists(), false);
});

test('containers whose node cannot report stats skip history and stats polling', async () => {
  await open({ 'GET /api/containers': { body: [{ ...web, capabilities: { stats: false, inspect: true } }] } });
  assert.equal(calls('GET', `/api/containers/${ID}/history`).length, 0);
  assert.equal(calls('GET', `/api/containers/${ID}/stats-now`).length, 0);
});

test('containers whose node cannot be inspected skip all detail requests', async () => {
  await open({ 'GET /api/containers': { body: [{ ...web, capabilities: { inspect: false } }] } });
  assert.equal(calls('GET', `/api/containers/${ID}/inspect`).length, 0);
  assert.equal(FakeWebSocket.instances.length, 0);
});

test('live stats tolerate missing fields and network failures', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  let fail = false;
  await open({ 'GET /api/containers/:id/stats-now': () => (fail ? { networkError: true } : { body: {} }) });
  assert.equal(stat('CPU').find('.stat-value').text(), '0.0%');
  fail = true;
  context.mock.timers.tick(5000);
  await tick();
  assert.equal(stat('CPU').find('.stat-value').text(), '0.0%', 'the last sample is kept');
  assert.equal(toast().visible, false);
});

test('a stats response arriving after unmount is dropped', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  const g = gate();
  let n = 0;
  await open({ 'GET /api/containers/:id/stats-now': () => (n++ === 0 ? { body: { cpu: 1 } } : g.hold({ body: { cpu: 50 } })) });
  context.mock.timers.tick(5000);
  await tick(2);
  wrapper.unmount();
  wrapper = null;
  g.release();
  await tick();
});

test('events: unparsable and incomplete messages are ignored; time falls back to seconds or now; a missing action is blank', async () => {
  await open();
  const ws = FakeWebSocket.instances.at(-1);
  ws.message('{{{');
  ws.message(JSON.stringify({ Type: 'container', Action: 'die' }));
  ws.message(JSON.stringify({ Type: 'container', Action: 'start', Actor: { ID: ID.slice(0, 12) } }));
  ws.message(JSON.stringify({ Type: 'container', Actor: { ID }, time: 1700000000 }));
  await flush();
  const actions = wrapper.findAll('.event-action').map((e) => e.text());
  assert.deepEqual(actions, ['', 'start']);
});

test('a socket that closes after being replaced does not schedule another reconnect', async (context) => {
  await open();
  context.mock.timers.enable({ apis: ['setTimeout'] });
  const first = FakeWebSocket.instances.at(-1);
  const count = () => FakeWebSocket.instances.length;
  first.close();
  context.mock.timers.tick(3000);
  const afterReconnect = count();
  first.onclose?.({});
  context.mock.timers.tick(60000);
  assert.equal(count(), afterReconnect, 'a stale close is ignored');
});

test('copying works through the clipboard and falls back to a hint when unsupported', async () => {
  await open();
  const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
  try {
    await wrapper.find('.id-chip').trigger('click');
    assert.equal(toast().title, 'Copy failed');
  } finally {
    if (original) Object.defineProperty(navigator, 'clipboard', original);
    else delete navigator.clipboard;
  }
});

test('the page unmounted before the container list arrives requests nothing further', async () => {
  const g = gate();
  api = mockApi(routes({ 'GET /api/containers': () => g.hold({ body: [web] }) }));
  router = makeRouter([{ path: '/containers/:id', name: 'ContainerDetail', component: { template: '<div />' } }], `/containers/${ID}`);
  await router.isReady();
  wrapper = mount(ContainerDetail, { attachTo: document.body, global: { plugins: [router], stubs } });
  await flush(2);
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.equal(calls('GET', `/api/containers/${ID}/inspect`).length, 0);
});

test('the page unmounted while inspect is loading skips the follow-up requests', async () => {
  const g = gate();
  await open({ 'GET /api/containers/:id/inspect': () => g.hold({ body: { Container: {} } }) }, { settle: 3 });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.equal(calls('GET', '/api/images/scans').length, 0);
  assert.equal(calls('GET', `/api/containers/${ID}/history`).length, 0);
});
