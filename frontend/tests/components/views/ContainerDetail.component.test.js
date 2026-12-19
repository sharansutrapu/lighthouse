import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { secureStorage } from '../../../src/utils/storage.js';
import {
  resetSession, signIn, makeRouter, text, findButton, bodyButton, gate, dialogEl, setEl, pressKey, importView, installFakeWebSocket, FakeWebSocket, ADMIN, VIEWER,
} from './_helpers.js';

const ContainerDetail = await importView('views/ContainerDetail.vue');

const GB = 1024 ** 3;
const MB = 1024 ** 2;
const ID = 'abcdef123456abcdef0123456789';
const ExplorerStub = defineComponent({ name: 'ContainerFileExplorer', props: ['containerId'], setup(props) { return () => h('div', { class: 'explorer-stub', 'data-id': props.containerId }); } });
const SlotStub = defineComponent({ name: 'FeatureSlot', props: ['name', 'context'], setup(props) { return () => h('div', { class: 'slot-stub', 'data-slot': props.name }); } });
const stubs = { ContainerFileExplorer: ExplorerStub, FeatureSlot: SlotStub };

const web = { id: ID, name: 'web', image: 'nginx:1', state: 'running', status: 'Up 2 hours', created: 1700000000 };
const inspect = {
  Platform: 'linux',
  Container: {
    Config: { Image: 'nginx:1.25', Cmd: ['nginx', '-g', 'daemon off;'], Env: ['A=1', 'SECRET=xyz=1', 'EMPTY'] },
    State: { StartedAt: '2026-01-02T03:04:05Z', FinishedAt: '0001-01-01T00:00:00Z' },
    HostConfig: { Memory: 512 * MB, NanoCpus: 1.5e9, RestartPolicy: { Name: 'always' } },
    NetworkSettings: { Ports: { '80/tcp': [{ HostIp: '', HostPort: '8080' }], '443/tcp': null, '25/tcp': [{ HostIp: '127.0.0.1', HostPort: '2525' }] } },
    SizeRw: 2 * MB,
    SizeRootFs: 100 * MB,
    RestartCount: 3,
  },
};
const scan = (createdAt, vulns) => ({ created_at: createdAt, result: JSON.stringify({ Results: [{ Target: 'alpine', Vulnerabilities: vulns }] }) });
const vulnA = { VulnerabilityID: 'CVE-1', PkgName: 'openssl', InstalledVersion: '1.0', Severity: 'HIGH', Title: 'overflow', PrimaryURL: 'https://nvd.example/CVE-1' };
const vulnB = { VulnerabilityID: 'CVE-2', PkgName: 'zlib', InstalledVersion: '2.0', Severity: 'LOW', Title: 'xss', PrimaryURL: 'javascript:alert(1)' };

let api;
let wrapper;
let router;
let restoreWs;
let scanStore;

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  sharedState.envShellPermission = true;
  restoreWs = installFakeWebSocket();
  scanStore = null;
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  restoreWs();
  resetDom();
  resetSession();
});

const routes = (extra = {}) => ({
  'GET /api/containers': { body: [web] },
  'GET /api/containers/:id/inspect': { body: inspect },
  'GET /api/containers/:id/history': { body: [] },
  'GET /api/containers/:id/stats-now': { body: { cpu: 12.34, memory: 256 * MB, net_rx: 1000, net_tx: 2000, disk_read: 0, disk_write: 0, pids: 7 } },
  'GET /api/images/scans': () => (scanStore ? { body: scanStore } : { status: 404, body: {} }),
  ...extra,
});
async function open(extra = {}, { path = `/containers/${ID}`, settle = 6, containers } = {}) {
  api = mockApi(routes({ ...(containers ? { 'GET /api/containers': { body: containers } } : {}), ...extra }));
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
const chip = (cls) => wrapper.find(`.action-chip.${cls}`);
const chips = () => wrapper.findAll('.action-rail .action-chip').map((c) => c.text());
const stat = (label) => wrapper.findAll('.stat-card').find((c) => c.find('.stat-label').text() === label);
const kv = (label) => wrapper.findAll('.kv-item').find((c) => c.find('.kv-label').text() === label)?.find('.kv-value').text();
const calls = (method, path) => api.callsTo(method, path);

test('renders the hero with name, id, image, status and state', async () => {
  await open();
  assert.equal(wrapper.find('h1').text(), 'web');
  assert.equal(wrapper.find('.id-chip').text(), ID);
  assert.match(wrapper.find('.meta-image').text(), /nginx:1/);
  assert.equal(wrapper.find('.hero-status').text(), 'Up 2 hours');
  assert.ok(wrapper.find('.state-pill.is-running').exists());
  assert.equal(wrapper.find('a.back-link').attributes('href'), '/containers');
  assert.equal(wrapper.find('.explorer-stub').attributes('data-id'), ID);
  assert.deepEqual(wrapper.findAll('.slot-stub').map((s) => s.attributes('data-slot')).sort(), ['container-detail', 'container-detail-actions']);
  assert.match(calls('GET', `/api/containers/${ID}/inspect`)[0].headers.authorization, /^Bearer /);
});

test('shows a placeholder while loading and "not found" for unknown or ambiguous ids', async () => {
  const g = gate();
  await open({ 'GET /api/containers': () => g.hold({ body: [web] }) }, { settle: 2 });
  assert.ok(wrapper.find('.detail-loading').exists());
  g.release();
  await flush();
  assert.equal(wrapper.find('.detail-loading').exists(), false);

  wrapper.unmount();
  api.restore();
  await open({}, { path: '/containers/deadbeefdeadbeef' });
  assert.match(text(wrapper), /Container not found/);
  assert.equal(wrapper.find('a.back-btn').attributes('href'), '/containers');
  assert.equal(calls('GET', '/api/containers/deadbeefdeadbeef/inspect').length, 1, 'inspect is still attempted');

  wrapper.unmount();
  api.restore();
  await open({}, { containers: [web, { ...web, id: `${ID.slice(0, 12)}ffff`, name: 'twin' }], path: `/containers/${ID.slice(0, 12)}` });
  assert.match(text(wrapper), /Container not found/, 'an ambiguous prefix is refused');

  wrapper.unmount();
  api.restore();
  await open({}, { path: `/containers/${ID.slice(0, 12)}` });
  assert.equal(wrapper.find('h1').text(), 'web', 'a unique 12 character prefix resolves');
});

test('overview, ports, limits and storage come from the inspect data', async () => {
  await open();
  assert.match(kv('Image'), /nginx:1\.25/);
  assert.equal(kv('Command'), 'nginx -g daemon off;');
  assert.equal(kv('Restart policy'), 'always');
  assert.equal(kv('Platform'), 'linux');
  assert.notEqual(kv('Started'), '—');
  assert.equal(kv('Finished'), '—', 'the zero timestamp means never');
  assert.equal(kv('Disk RW (Used)'), '2MB');
  assert.deepEqual(wrapper.findAll('.port-row').map((r) => r.text()), ['0.0.0.0:8080 → 80/tcp', '127.0.0.1:2525 → 25/tcp', '443/tcp']);
  assert.equal(stat('Memory limit').find('.stat-value').text(), '512MB');
  assert.equal(stat('CPU limit').find('.stat-value').text(), '1.5 CPUs');
  assert.match(stat('Storage').text(), /2MB RW.*100MB Total/);
  assert.equal(stat('Restarts').find('.stat-value').text(), '3');
});

test('missing inspect data falls back to the list values and shows empty states', async () => {
  await open({ 'GET /api/containers/:id/inspect': { status: 500, body: {} } });
  assert.match(kv('Image'), /nginx:1/);
  assert.equal(kv('Command'), '—');
  assert.match(text(wrapper), /No exposed ports/);
  assert.match(text(wrapper), /No environment variables match your filter\./);
  assert.equal(stat('Memory limit').find('.stat-value').text(), 'No Limit');
  assert.equal(stat('CPU limit').find('.stat-value').text(), 'No Limit');
  assert.equal(stat('Restarts').find('.stat-value').text(), '0');

  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/containers/:id/inspect': { networkError: true } });
  assert.equal(wrapper.find('h1').text(), 'web');
});

test('environment values are masked until revealed and can be filtered', async () => {
  await open();
  const rows = () => wrapper.findAll('.env-row');
  assert.equal(rows().length, 3);
  assert.ok(rows().every((r) => r.find('.env-val').text() === '••••••••'));
  const reveal = wrapper.find('button[aria-label="Reveal value of SECRET"]');
  assert.equal(reveal.attributes('aria-pressed'), 'false');
  await reveal.trigger('click');
  assert.equal(rows().find((r) => r.text().includes('SECRET')).find('.env-val').text(), 'xyz=1');
  assert.equal(wrapper.find('button[aria-label="Hide value of SECRET"]').attributes('aria-pressed'), 'true');
  await wrapper.find('button[aria-label="Hide value of SECRET"]').trigger('click');
  assert.equal(rows().find((r) => r.text().includes('SECRET')).find('.env-val').text(), '••••••••');

  await wrapper.find('input[aria-label="Filter environment variables"]').setValue('  secret ');
  assert.equal(rows().length, 1);
  await wrapper.find('input[aria-label="Filter environment variables"]').setValue('xyz');
  assert.equal(rows().length, 1, 'values are searched as well');
  await wrapper.find('input[aria-label="Filter environment variables"]').setValue('nothing');
  assert.match(text(wrapper), /No environment variables match your filter\./);
});

test('admins see every action for a running container; stopped containers offer Start instead of Stop', async () => {
  await open();
  assert.deepEqual(chips(), ['Logs', 'Shell', 'Restart', 'Stop', 'Delete', 'Scan Image']);
  wrapper.unmount();
  api.restore();
  await open({}, { containers: [{ ...web, state: 'exited' }] });
  assert.deepEqual(chips(), ['Logs', 'Start', 'Restart', 'Delete', 'Scan Image']);
});

test('restricted users only see actions they and the server allow', async () => {
  signIn(VIEWER);
  await open();
  assert.deepEqual(chips(), ['Logs']);
  assert.equal(wrapper.find('.resource-tuning-section').exists(), false);

  wrapper.unmount();
  api.restore();
  signIn({ ...VIEWER, can_restart: true, can_stop: true, can_run_scans: true });
  sharedState.envRestartPermission = true;
  sharedState.envStopPermission = false;
  await open();
  assert.deepEqual(chips(), ['Logs', 'Restart', 'Scan Image']);

  wrapper.unmount();
  api.restore();
  signIn({ ...VIEWER, can_shell: true });
  sharedState.envShellPermission = false;
  await open();
  assert.equal(chips().includes('Shell'), false, 'shell needs the server-wide switch too');
});

test('platform containers cannot be stopped or deleted and remote capabilities hide actions', async () => {
  await open({}, { containers: [{ ...web, is_platform: true }] });
  assert.deepEqual(chips(), ['Logs', 'Shell', 'Restart', 'Scan Image']);
  wrapper.unmount();
  api.restore();
  await open({}, { containers: [{ ...web, is_remote: true, node_id: 'edge-1', capabilities: { logs: false, shell: false, actions: false, scan: false, stats: false, inspect: false } }] });
  assert.deepEqual(chips(), []);
  assert.match(text(wrapper), /Remote workload on edge-1/);
  assert.equal(wrapper.find('.stats-grid').exists(), false);
  assert.equal(wrapper.find('.detail-panels').exists(), false, 'inspect-less workloads show no panels');
  assert.equal(calls('GET', `/api/containers/${ID}/inspect`).length, 0);
});

test('Logs and Shell navigate with the container id', async () => {
  await open();
  await chip('logs').trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.path, '/logs');
  assert.equal(router.currentRoute.value.query.c, ID);
  await router.push(`/containers/${ID}`);
  await chip('shell').trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.path, '/shell');
  assert.equal(router.currentRoute.value.query.c, ID);
});

test('action confirmation: Cancel and Escape send nothing; Confirm posts the action', async () => {
  await open({ 'POST /api/containers/:id/action': { body: {} } });
  await chip('stop').trigger('click');
  assert.match(dialogEl().textContent, /Are you sure you want to stop\s*web\?/);
  bodyButton('Cancel').click();
  await flush();
  assert.equal(dialogEl(), null);
  await chip('stop').trigger('click');
  pressKey('Escape');
  await flush();
  assert.equal(dialogEl(), null);
  assert.equal(calls('POST', `/api/containers/${ID}/action`).length, 0);

  await chip('stop').trigger('click');
  bodyButton('Confirm').click();
  await flush();
  const [post] = calls('POST', `/api/containers/${ID}/action`);
  assert.deepEqual(post.body, { action: 'stop' });
  assert.equal(toast().message, 'Action stop executed.');
  assert.equal(dialogEl(), null);
  assert.equal(calls('GET', `/api/containers/${ID}/inspect`).length, 2, 'inspect is reloaded after an action');
});

test('action failures (403 and network) are toasted and the page stays', async () => {
  await open({ 'POST /api/containers/:id/action': { status: 403, body: { error: 'Stopping is disabled on this server' } } });
  await chip('restart').trigger('click');
  bodyButton('Confirm').click();
  await flush();
  assert.equal(toast().type, 'error');
  assert.equal(toast().message, 'Stopping is disabled on this server');
  assert.equal(wrapper.find('h1').text(), 'web');

  api.restore();
  api = mockApi(routes({ 'POST /api/containers/:id/action': { networkError: true } }));
  await chip('restart').trigger('click');
  bodyButton('Confirm').click();
  await flush();
  assert.match(toast().message, /server could not be reached/);
});

test('double clicking Confirm sends the action once and shows the processing overlay', async () => {
  const g = gate();
  await open({ 'POST /api/containers/:id/action': () => g.hold({ body: {} }) });
  await chip('restart').trigger('click');
  const confirm = bodyButton('Confirm');
  confirm.click();
  confirm.click();
  await flush(2);
  assert.equal(calls('POST', `/api/containers/${ID}/action`).length, 1);
  assert.match(document.body.textContent, /Processing Action\.\.\./);
  g.release();
  await flush();
  assert.doesNotMatch(document.body.textContent, /Processing Action/);
});

test('removing the container returns to the containers list', async () => {
  await open({ 'POST /api/containers/:id/action': { body: {} } });
  await chip('delete').trigger('click');
  assert.match(dialogEl().textContent, /remove/);
  bodyButton('Confirm').click();
  await flush();
  assert.deepEqual(calls('POST', `/api/containers/${ID}/action`)[0].body, { action: 'remove' });
  assert.equal(router.currentRoute.value.path, '/containers');
});

test('live stats are shown and refreshed every 5 seconds, with network/disk rates between samples', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval', 'Date'], now: Date.now() });
  let step = 0;
  await open({
    'GET /api/containers/:id/stats-now': () => {
      step += 1;
      return { body: { cpu: 10 * step, memory: 256 * MB, net_rx: step * 10 * MB, net_tx: 0, disk_read: step * 5 * MB, disk_write: 0, pids: step === 1 ? 0 : 9 } };
    },
  });
  assert.equal(stat('CPU').find('.stat-value').text(), '10.0%');
  assert.equal(stat('Processes').find('.stat-value').text(), '—');
  assert.match(stat('Network (Rx / Tx)').text(), /— ↓/, 'no rate from a single sample');
  const before = calls('GET', `/api/containers/${ID}/stats-now`).length;
  context.mock.timers.tick(5000);
  await tick();
  assert.equal(calls('GET', `/api/containers/${ID}/stats-now`).length, before + 1);
  assert.equal(stat('CPU').find('.stat-value').text(), `${(10 * (before + 1)).toFixed(1)}%`);
  assert.match(stat('Network (Rx / Tx)').find('.stat-value').text(), /2MB\/s ↓/);
  assert.match(stat('Disk I/O (R / W)').find('.stat-value').text(), /1MB\/s R/);
  assert.equal(stat('Processes').find('.stat-value').text(), '9');
});
test('a counter reset shows no rate instead of a negative one', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval', 'Date'], now: Date.now() });
  let step = 0;
  await open({
    'GET /api/containers/:id/stats-now': () => {
      step += 1;
      return { body: { cpu: 1, memory: 1, net_rx: step === 1 ? 10 * MB : 1, net_tx: 0, disk_read: 0, disk_write: 0, pids: 1 } };
    },
  });
  context.mock.timers.tick(5000);
  await tick();
  assert.match(stat('Network (Rx / Tx)').find('.stat-value').text(), /— ↓/);
});

test('stats polling is skipped for stopped containers and for nodes without stats', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open({}, { containers: [{ ...web, state: 'exited' }] });
  assert.equal(wrapper.find('.stats-grid').exists(), false);
  context.mock.timers.tick(20000);
  await tick();
  assert.equal(calls('GET', `/api/containers/${ID}/stats-now`).length, 0);
});

test('live resource tuning validates input and posts the new limits', async () => {
  await open({ 'POST /api/containers/:id/update': { body: {} } });
  const apply = () => findButton(wrapper, /Apply Live Changes|Applying/);
  assert.notEqual(apply().attributes('disabled'), undefined);
  assert.match(wrapper.find('.resource-tuning-section [role="alert"]').text(), /Enter a memory limit or CPU shares to apply\./);

  await wrapper.find('#tune-mem').setValue('1.5');
  assert.match(wrapper.find('.resource-tuning-section [role="alert"]').text(), /Enter whole numbers of zero or more\./);
  await wrapper.find('#tune-mem').setValue('-4');
  assert.match(wrapper.find('.resource-tuning-section [role="alert"]').text(), /whole numbers/);
  assert.notEqual(apply().attributes('disabled'), undefined);

  await wrapper.find('#tune-mem').setValue('512');
  await wrapper.find('#tune-shares').setValue('2048');
  assert.equal(wrapper.find('.resource-tuning-section [role="alert"]').exists(), false);
  assert.equal(apply().attributes('disabled'), undefined);
  await apply().trigger('click');
  await flush();
  assert.deepEqual(calls('POST', `/api/containers/${ID}/update`)[0].json, { memory_mb: 512, cpu_shares: 2048 });
  assert.equal(toast().message, 'Container resources updated live.');
});

test('tuning errors are toasted and a second click is ignored while applying', async () => {
  const g = gate();
  await open({ 'POST /api/containers/:id/update': () => g.hold({ status: 400, body: { error: 'memory below the minimum' } }) });
  await wrapper.find('#tune-mem').setValue('1');
  const apply = wrapper.find('.resource-tuning-section button').element;
  apply.click();
  apply.click();
  await flush(2);
  assert.equal(calls('POST', `/api/containers/${ID}/update`).length, 1);
  assert.match(wrapper.find('.resource-tuning-section button').text(), /Applying\.\.\./);
  g.release();
  await flush();
  assert.equal(toast().message, 'memory below the minimum');

  api.restore();
  api = mockApi(routes({ 'POST /api/containers/:id/update': { networkError: true } }));
  await wrapper.find('.resource-tuning-section button').trigger('click');
  await flush();
  assert.match(toast().message, /server could not be reached/);
});

test('stored scan results are shown with safe links only', async () => {
  scanStore = scan('2026-01-01T00:00:00Z', [vulnA, vulnB]);
  await open();
  const rows = wrapper.findAll('.vuln-table tbody tr');
  assert.equal(rows.length, 2);
  assert.equal(rows[0].find('a').attributes('href'), 'https://nvd.example/CVE-1');
  assert.equal(rows[0].find('a').attributes('rel'), 'noopener noreferrer');
  assert.match(rows[0].text(), /openssl \(1\.0\).*HIGH.*overflow/);
  assert.equal(rows[1].find('a').exists(), false, 'javascript: links are not rendered');
  assert.match(rows[1].text(), /CVE-2/);
});

test('scan areas show clean, failed and empty states', async () => {
  scanStore = scan('2026-01-01T00:00:00Z', []);
  await open();
  assert.match(text(wrapper), /No vulnerabilities found\./);
  wrapper.unmount();
  api.restore();
  scanStore = { created_at: 'x', result: JSON.stringify({ Error: 'registry unreachable' }) };
  await open();
  assert.match(text(wrapper), /Scan failed: registry unreachable/);
  wrapper.unmount();
  api.restore();
  scanStore = null;
  await open();
  assert.match(text(wrapper), /No scan results available yet\./);
});

test('Scan Image starts a scan and polls every 3 seconds until a newer result appears', async (context) => {
  scanStore = scan('2026-01-01T00:00:00Z', []);
  await open({ 'POST /api/containers/:id/scan': { status: 202, body: {} } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await wrapper.findAll('.action-chip').find((c) => c.text() === 'Scan Image').trigger('click');
  await tick();
  assert.equal(calls('POST', `/api/containers/${ID}/scan`).length, 1);
  assert.equal(toast().message, 'Scan started');
  assert.match(text(wrapper), /Scanning in progress\.\.\./);
  await wrapper.findAll('.action-chip').find((c) => c.text() === 'Scan Image').trigger('click');
  assert.equal(calls('POST', `/api/containers/${ID}/scan`).length, 1, 'a running scan cannot be started again');

  const lookups = () => calls('GET', '/api/images/scans').length;
  const before = lookups();
  context.mock.timers.tick(3000);
  await tick();
  assert.equal(lookups(), before + 1);
  assert.match(text(wrapper), /Scanning in progress/, 'an unchanged scan date does not finish the scan');

  scanStore = scan('2026-01-02T00:00:00Z', [vulnA]);
  context.mock.timers.tick(3000);
  await tick();
  assert.doesNotMatch(text(wrapper), /Scanning in progress/);
  assert.equal(wrapper.findAll('.vuln-table tbody tr').length, 1);
});

test('a scan that never completes times out; start failures are reported', async (context) => {
  await open({ 'POST /api/containers/:id/scan': { body: {} } });
  context.mock.timers.enable({ apis: ['setTimeout'] });
  await wrapper.findAll('.action-chip').find((c) => c.text() === 'Scan Image').trigger('click');
  await tick();
  for (let i = 0; i < 31; i += 1) {
    context.mock.timers.tick(3000);
    await tick(3);
  }
  assert.equal(toast().title, 'Timeout');
  assert.doesNotMatch(text(wrapper), /Scanning in progress/);

  api.restore();
  api = mockApi(routes({ 'POST /api/containers/:id/scan': { status: 403, body: { error: 'Scans are disabled' } } }));
  await wrapper.findAll('.action-chip').find((c) => c.text() === 'Scan Image').trigger('click');
  await tick();
  assert.equal(toast().title, 'Scan failed');
  assert.equal(toast().message, 'Scans are disabled');
  assert.doesNotMatch(text(wrapper), /Scanning in progress/);

  api.restore();
  api = mockApi(routes({ 'POST /api/containers/:id/scan': { networkError: true } }));
  await wrapper.findAll('.action-chip').find((c) => c.text() === 'Scan Image').trigger('click');
  await tick();
  assert.equal(toast().message, 'Failed to start scan');
});

test('history charts appear once history exists and the range pills refetch', async () => {
  const minutesAgo = (m) => new Date(Date.now() - m * 60000).toISOString();
  await open({ 'GET /api/containers/:id/history': { body: [{ timestamp: minutesAgo(5), cpu: 20, memory: GB }, { timestamp: minutesAgo(10), cpu: 10, memory: GB }] } });
  assert.equal(calls('GET', `/api/containers/${ID}/history`)[0].query.duration, '1h');
  assert.equal(wrapper.findAll('.chart-stub').length, 2);
  assert.equal(wrapper.find('.chart-stub').attributes('data-labels'), '61');
  const pill = (label) => wrapper.findAll('.page-filter-pill').find((p) => p.text() === label);
  assert.equal(pill('1H').attributes('aria-pressed'), 'true');
  await pill('12H').trigger('click');
  await flush();
  assert.equal(calls('GET', `/api/containers/${ID}/history`).at(-1).query.duration, '12h');
  assert.equal(pill('12H').attributes('aria-pressed'), 'true');
  assert.equal(wrapper.find('.chart-stub').attributes('data-labels'), '73');
});

test('without history the performance panel is hidden and failures are tolerated', async () => {
  await open();
  assert.equal(wrapper.find('.charts-grid').exists(), false);
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/containers/:id/history': { networkError: true } });
  assert.equal(wrapper.find('.charts-grid').exists(), false);
});

test('the events socket authenticates and lists only this container\'s events', async () => {
  await open();
  const ws = FakeWebSocket.instances.at(-1);
  assert.equal(ws.url, 'ws://localhost:8000/ws/events');
  assert.deepEqual(ws.protocols, ['lighthouse-auth', secureStorage.getItem('token')]);
  assert.match(text(wrapper), /Waiting for events\.\.\./);
  ws.open();
  ws.message(JSON.stringify({ Type: 'container', Action: 'exec_start: ls', Actor: { ID }, time: 1700000000 }));
  ws.message(JSON.stringify({ Type: 'container', Action: 'die', Actor: { ID: 'ffffffffffff' }, time: 1700000001 }));
  ws.message(JSON.stringify({ Type: 'image', Action: 'pull', Actor: { ID } }));
  ws.message('not json');
  ws.message(JSON.stringify({ Type: 'container', Action: 'start', Actor: { ID: ID.slice(0, 12) }, timeNano: 1700000002000000000 }));
  await flush();
  assert.deepEqual(wrapper.findAll('.event-action').map((e) => e.text()), ['start', 'exec_start']);
  assert.equal(wrapper.find('.panel-head .badge').text(), '2');
});

test('the event feed keeps at most 50 entries', async () => {
  await open();
  const ws = FakeWebSocket.instances.at(-1);
  for (let i = 0; i < 60; i += 1) ws.message(JSON.stringify({ Type: 'container', Action: `a${i}`, Actor: { ID }, time: 1700000000 + i }));
  await flush();
  assert.equal(wrapper.findAll('.event-row').length, 50);
  assert.equal(wrapper.find('.event-action').text(), 'a59');
});

test('a dropped events socket reconnects with backoff and stops after unmount', async (context) => {
  await open();
  context.mock.timers.enable({ apis: ['setTimeout'] });
  const count = () => FakeWebSocket.instances.length;
  const start = count();
  FakeWebSocket.instances.at(-1).close();
  context.mock.timers.tick(2999);
  assert.equal(count(), start);
  context.mock.timers.tick(1);
  assert.equal(count(), start + 1);
  FakeWebSocket.instances.at(-1).close();
  context.mock.timers.tick(5999);
  assert.equal(count(), start + 1, 'the second retry waits longer');
  context.mock.timers.tick(1);
  assert.equal(count(), start + 2);

  FakeWebSocket.instances.at(-1).open();
  const last = FakeWebSocket.instances.at(-1);
  FakeWebSocket.instances.at(-1).close();
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(60000);
  assert.equal(count(), start + 2, 'no reconnect after leaving the page');
  assert.equal(last.closed, true);
});

test('unmounting closes the socket and stops stats polling', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  const ws = FakeWebSocket.instances.at(-1);
  const before = calls('GET', `/api/containers/${ID}/stats-now`).length;
  wrapper.unmount();
  wrapper = null;
  assert.equal(ws.closed, true);
  context.mock.timers.tick(60000);
  await tick();
  assert.equal(calls('GET', `/api/containers/${ID}/stats-now`).length, before);
});

test('copying the container id uses the clipboard and reports failures', async () => {
  const copied = [];
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (v) => { copied.push(v); } } });
  try {
    await open();
    await wrapper.find('.id-chip').trigger('click');
    await flush();
    assert.deepEqual(copied, [ID]);
    assert.equal(toast().title, 'Copied');
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('no'); } } });
    await wrapper.find('.id-chip').trigger('click');
    await flush();
    assert.equal(toast().title, 'Copy failed');
  } finally {
    delete navigator.clipboard;
  }
  await wrapper.find('.id-chip').trigger('click');
  assert.equal(toast().title, 'Copy failed');
});

test('navigating to another container resets the page and reloads its data', async () => {
  const other = { ...web, id: 'ffff00001111ffff00001111', name: 'other' };
  await open({}, { containers: [web, other] });
  assert.equal(wrapper.find('h1').text(), 'web');
  await router.push(`/containers/${other.id}`);
  await flush(8);
  assert.equal(wrapper.find('h1').text(), 'other');
  assert.equal(calls('GET', `/api/containers/${other.id}/inspect`).length, 1);
  assert.equal(wrapper.find('.explorer-stub').attributes('data-id'), other.id);
});
