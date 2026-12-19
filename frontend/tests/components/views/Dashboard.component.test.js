import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { resetSession, signIn, mountView, text, findButton, gate, importView, ADMIN, VIEWER } from './_helpers.js';

const Dashboard = await importView('views/Dashboard.vue');

const GB = 1024 ** 3;
const TableStub = defineComponent({
  name: 'ContainerTable',
  props: ['stateFilter', 'searchQuery', 'embedded'],
  setup() {
    return () => h('div', { class: 'table-stub' });
  },
});
const ReclaimStub = defineComponent({
  name: 'DiskReclaimModal',
  emits: ['close', 'reclaimed'],
  setup(_, { emit }) {
    return () => h('div', { class: 'reclaim-stub' }, [h('button', { class: 'reclaim-close', onClick: () => emit('close') }, 'c'), h('button', { class: 'reclaim-done', onClick: () => emit('reclaimed') }, 'r')]);
  },
});
const SlotStub = defineComponent({ name: 'FeatureSlot', props: ['name'], setup(props) { return () => h('div', { class: 'slot-stub', 'data-slot': props.name }); } });
const stubs = { ContainerTable: TableStub, DiskReclaimModal: ReclaimStub, FeatureSlot: SlotStub };

const containers = [
  { id: 'a1', name: '/web', image: 'nginx:1', image_id: 'sha-nginx', state: 'running', cpu: 70, memory: 1 * GB },
  { id: 'b2', name: '/db', image: 'pg:1', image_id: 'sha-pg', state: 'running', cpu: 5, memory: 4 * GB },
  { id: 'c3', name: '/job', image: 'nginx:1', image_id: 'sha-nginx', state: 'exited', cpu: 0, memory: 0 },
  { id: 'd4', name: '/idle', image: 'redis:1', image_id: 'sha-redis', state: 'running', cpu: 1, memory: 1 },
];

const scanFor = (counts) => ({
  created_at: '2026-01-01T00:00:00Z',
  result: JSON.stringify({
    Results: [{ Target: 't', Vulnerabilities: Object.entries(counts).flatMap(([sev, n]) => Array.from({ length: n }, (_, i) => ({ VulnerabilityID: `${sev}-${i}`, PkgName: 'p', InstalledVersion: '1', Severity: sev }))) }],
  }),
});

let api;
let wrapper;
let router;

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  sharedState.currentUser = { ...ADMIN, username: 'root' };
  sharedState.systemStats = { cpu: 0, usedMemGB: 0, memory: '0 / 0' };
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

const routes = (extra = {}) => ({
  'GET /api/containers': { body: containers },
  'GET /api/images': { body: { Items: [{ Id: 'sha-nginx', Size: 2 * GB }, { Id: 'sha-old', Size: 1 * GB }, { Id: 'sha-older', Size: 0 }] } },
  'GET /api/volumes': { body: { Volumes: [{ Name: 'v1', Driver: 'local' }, { Name: 'v2', Driver: 'nfs' }] } },
  'GET /api/networks': { body: { Items: [{ Id: 'n1', Driver: 'bridge' }, { Id: 'n2', Driver: 'overlay' }, { Id: 'n3', Driver: 'bridge' }] } },
  'GET /api/images/scans': (req) =>
    ({ 'nginx:1': { body: scanFor({ CRITICAL: 2, HIGH: 1 }) }, 'pg:1': { body: scanFor({ HIGH: 3, LOW: 5 }) }, 'redis:1': { body: scanFor({ LOW: 1 }) } })[req.query.image] || { status: 404, body: {} },
  ...extra,
});
async function open(extra = {}, options = {}) {
  api = mockApi(routes(extra));
  ({ wrapper, router } = await mountView(Dashboard, { global: { stubs }, ...options }));
}
const metric = (variant) => wrapper.find(`.metric-card.${variant}`);
const scanCalls = () => api.callsTo('GET', '/api/images/scans');
const tick = async (n = 6) => {
  for (let i = 0; i < n; i += 1) await new Promise((r) => setImmediate(r));
};

test('shows the greeting, username and fleet counts', async () => {
  await open();
  assert.match(wrapper.find('.hero-title').text(), /^Good (morning|afternoon|evening), root$/);
  assert.match(wrapper.find('.hero-sub').text(), /4 containers across your Docker host\s+· 3 running/);
  assert.match(text(wrapper), /Live overview/);
  const fleet = metric('variant-fleet').text();
  assert.match(fleet, /4Total containers/);
  assert.match(fleet, /75%/);
  assert.match(fleet, /3 running · 1 stopped/);
  assert.match(metric('variant-live').text(), /3Running now/);
  assert.match(metric('variant-live').text(), /75% of fleet is healthy/);
  assert.match(metric('variant-idle').text(), /1Stopped/);
  assert.match(metric('variant-idle').text(), /1 container offline/);
  assert.deepEqual(wrapper.findAll('.slot-stub').map((s) => s.attributes('data-slot')), ['dashboard-top']);
});

test('the greeting follows the time of day', async (context) => {
  const cases = [[9, /Good morning/], [14, /Good afternoon/], [21, /Good evening/]];
  for (const [hour, pattern] of cases) {
    context.mock.timers.enable({ apis: ['Date'], now: new Date(2026, 0, 2, hour, 0, 0).getTime() });
    await open();
    assert.match(wrapper.find('.hero-title').text(), pattern);
    wrapper.unmount();
    api.restore();
    context.mock.timers.reset();
  }
  wrapper = null;
});

test('falls back to "there" when the user has no name and says so for an empty fleet', async () => {
  sharedState.currentUser = { is_admin: true };
  await open({ 'GET /api/containers': { body: [] } });
  assert.match(wrapper.find('.hero-title').text(), /, there$/);
  assert.match(wrapper.find('.hero-sub').text(), /0 containers across/);
  assert.match(metric('variant-idle').text(), /All services operational/);
  assert.match(metric('variant-fleet').text(), /0%/);
});

test('the metric cards show a skeleton during the first load only', async () => {
  const g = gate();
  await open({ 'GET /api/containers': () => g.hold({ body: containers }) }, { settle: 2 });
  assert.equal(wrapper.findAll('.metric-card-skeleton').length, 4);
  g.release();
  await flush();
  assert.equal(wrapper.findAll('.metric-card-skeleton').length, 0);
  assert.ok(metric('variant-fleet').exists());
});

test('host card shows CPU, cores and memory with pressure colours', async () => {
  sharedState.systemStats = { cpu: 85.55, cores: 4, memory: 2 * GB, total_memory: 8 * GB };
  await open();
  const host = metric('variant-host');
  assert.match(host.text(), /CPU.*85\.5%|CPU.*85\.6%/);
  assert.match(host.text(), /4 cores/);
  assert.match(host.text(), /25% of 8GB/);
  assert.match(host.text(), /High resource pressure/);
  assert.match(host.find('.host-fill').attributes('style'), /var\(--error\)/);
  assert.match(host.find('.host-fill').attributes('style'), /width: 85\.55%/);
});

test('host card handles placeholder stats and moderate or low load', async () => {
  await open();
  assert.match(metric('variant-host').text(), /Total memory unavailable/);
  assert.match(metric('variant-host').text(), /System running smoothly/);
  assert.match(metric('variant-host').find('.host-fill').attributes('style'), /var\(--accent\)/);

  sharedState.systemStats = { cpu: 60, cores: 1, memory: 1 * GB, total_memory: 8 * GB };
  await flush();
  assert.match(metric('variant-host').text(), /Moderate system load/);
  assert.match(metric('variant-host').text(), /1 core(?!s)/);
  assert.doesNotMatch(metric('variant-host').text(), /1 cores/);
});

test('top consumers rank by combined CPU and memory share (top three)', async () => {
  sharedState.systemStats = { cpu: 1, cores: 1, memory: 1, total_memory: 8 * GB };
  await open();
  const names = wrapper.findAll('.top-consumers').find((s) => s.find('h2').text() === 'Top Consumers').findAll('.consumer-name').map((n) => n.text());
  assert.deepEqual(names, ['/web', '/db', '/idle']);
});

test('hub mode: node topology, hub wording and no remote workloads among top consumers', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub-1';
  await open({
    'GET /api/containers': {
      body: [
        { id: 'l1', name: '/local', image: 'x', state: 'running', cpu: 1, memory: 1 },
        { id: 'r1', name: '/remote', image: 'y', state: 'exited', cpu: 99, memory: 1, node_id: 'edge-1', is_remote: true },
        { id: 'r2', name: '/remote2', image: 'y', state: 'running', cpu: 50, memory: 1, node_id: 'edge-1', is_remote: true },
      ],
    },
  });
  assert.match(text(wrapper), /Cluster overview/);
  assert.match(wrapper.find('.hero-sub').text(), /3 containers across 2 nodes/);
  const items = wrapper.findAll('.node-summary-item');
  assert.equal(items.length, 2);
  assert.match(items[0].text(), /hub-1.*Hub · 1\/1 running/);
  assert.match(items[1].text(), /edge-1.*Spoke · 1\/2 running/);
  assert.equal(items[1].attributes('href'), '/containers?node=edge-1');
  assert.ok(wrapper.find('a[href="/nodes"]').exists(), 'admins can manage nodes');
  assert.match(text(wrapper), /Hub Top Consumers/);
  assert.doesNotMatch(wrapper.find('.consumers-grid').text(), /remote/);
  assert.match(text(wrapper), /Hub Engine Resources/);
  assert.match(metric('variant-host').text(), /Local control plane · hub-1/);
});

test('hub mode hides node management for non-admins', async () => {
  signIn(VIEWER);
  sharedState.deploymentMode = 'hub';
  await open();
  assert.equal(wrapper.find('a[href="/nodes"]').exists(), false);
});

test('security risks list the most vulnerable containers; scans are requested once per image', async () => {
  await open();
  const section = wrapper.findAll('.top-consumers').find((s) => s.find('h2').text() === 'Security Risks');
  const rows = section.findAll('.consumer-card');
  assert.deepEqual(rows.map((r) => r.find('.consumer-name').text()), ['web', 'job', 'db']);
  assert.match(rows[0].text(), /Critical2.*High1/);
  assert.match(rows[2].text(), /Critical0.*High3/);
  assert.deepEqual(scanCalls().map((c) => c.query.image).sort(), ['nginx:1', 'pg:1', 'redis:1']);
  assert.equal(scanCalls().filter((c) => c.query.image === 'nginx:1').length, 1);
});

test('failed, error-marked and capability-less scans are skipped; no section without risks', async () => {
  await open({
    'GET /api/containers': { body: [{ id: 'x1', name: '/x', image: 'broken:1', state: 'running' }, { id: 'x2', name: '/y', image: 'remote:1', state: 'running', capabilities: { scan: false } }, { id: 'x3', name: '/z', image: 'err:1', state: 'running' }] },
    'GET /api/images/scans': (req) => (req.query.image === 'err:1' ? { body: { created_at: 'x', result: JSON.stringify({ Error: 'scanner down' }) } } : { networkError: true }),
  });
  assert.equal(wrapper.findAll('.top-consumers').some((s) => s.find('h2').text() === 'Security Risks'), false);
  assert.equal(scanCalls().some((c) => c.query.image === 'remote:1'), false);
});

test('a scan lookup that failed on the network is retried on the next container refresh', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  let failing = true;
  await open({
    'GET /api/containers': { body: [containers[0]] },
    'GET /api/images/scans': () => (failing ? { networkError: true } : { body: scanFor({ CRITICAL: 1 }) }),
  });
  assert.equal(scanCalls().length, 1);
  failing = false;
  context.mock.timers.tick(8000);
  await flush();
  assert.equal(scanCalls().length, 2);
  assert.match(text(wrapper), /Security Risks/);
});

test('engine resource tiles summarise images, volumes and networks', async () => {
  await open();
  const tile = (name) => wrapper.findAll('.consumer-card').find((c) => c.find('.consumer-name').text() === name);
  assert.match(tile('Images').text(), /3 total/);
  assert.match(tile('Images').text(), /Disk Usage3GB/);
  assert.match(tile('Images').text(), /2 stale/, 'images no container uses are counted as unused');
  assert.match(tile('Volumes').text(), /2 total/);
  assert.match(tile('Volumes').text(), /Local Driver1 volume\(s\)/);
  assert.match(tile('Volumes').text(), /Other Drivers1 volume\(s\)/);
  assert.match(tile('Networks').text(), /3 total/);
  assert.match(tile('Networks').text(), /Bridge Driver2 network\(s\)/);
  assert.equal(tile('Images').find('a').attributes('href'), '/images');
  assert.equal(tile('Volumes').find('a').attributes('href'), '/volumes');
  assert.equal(tile('Networks').find('a').attributes('href'), '/networks');
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('bare-array engine responses are understood', async () => {
  await open({ 'GET /api/images': { body: [{ Id: 'i', Size: 1 }] }, 'GET /api/volumes': { body: [{ Name: 'v', Driver: 'local' }] }, 'GET /api/networks': { body: [{ Id: 'n', Driver: 'bridge' }] } });
  assert.match(text(wrapper), /1 total/);
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('hub mode counts only local-node engine resources', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub-1';
  await open({
    'GET /api/images': { body: { Items: [{ Id: 'a', Size: 1, node_id: 'hub-1' }, { Id: 'b', Size: 1 }, { Id: 'c', Size: 1, node_id: 'edge-1' }] } },
  });
  const tile = wrapper.findAll('.consumer-card').find((c) => c.find('.consumer-name').text() === 'Images');
  assert.match(tile.text(), /2 total/);
});

test('partial and total engine failures are reported', async () => {
  await open({ 'GET /api/images': { status: 500, body: {} }, 'GET /api/networks': { status: 403, body: {} } });
  assert.match(wrapper.find('[role="alert"]').text(), /Could not load images, networks\./);
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/volumes': { networkError: true } });
  assert.match(wrapper.find('[role="alert"]').text(), /The server could not be reached/);
});

test('Diagnostics is offered to admins and users with can_view_system_health only', async () => {
  await open();
  assert.ok(wrapper.find('a[href="/health"]').exists());
  wrapper.unmount();
  api.restore();

  signIn(VIEWER);
  await open();
  assert.equal(wrapper.find('a[href="/health"]').exists(), false);
  wrapper.unmount();
  api.restore();

  sharedState.currentUser = { ...VIEWER, can_view_system_health: true };
  await open();
  assert.ok(wrapper.find('a[href="/health"]').exists());
  assert.equal(wrapper.find('a[href="/containers"]').exists(), true);
});

test('table filter pills, search and clear control what the container table receives', async () => {
  await open();
  const table = () => wrapper.findComponent(TableStub);
  assert.equal(table().props('stateFilter'), 'stopped');
  assert.match(text(wrapper), /Anomalous containers/);
  const pill = (label) => wrapper.findAll('.filter-pill').find((p) => p.text().startsWith(label));
  assert.match(pill('All').text(), /4/);
  assert.match(pill('Running').text(), /3/);
  assert.match(pill('Stopped').text(), /1/);
  assert.equal(pill('Stopped').attributes('aria-pressed'), 'true');
  await pill('Running').trigger('click');
  assert.equal(table().props('stateFilter'), 'running');
  assert.match(text(wrapper), /Running containers.*currently up and serving traffic/);
  await pill('All').trigger('click');
  assert.match(text(wrapper), /Every container across your fleet/);

  assert.equal(wrapper.find('.search-clear').exists(), false);
  await wrapper.find('input[aria-label="Search containers"]').setValue('redis');
  assert.equal(table().props('searchQuery'), 'redis');
  await wrapper.find('.search-clear').trigger('click');
  assert.equal(table().props('searchQuery'), '');
  assert.equal(wrapper.find('.search-clear').exists(), false);
});

test('Refresh reloads containers and engine data, spins for 500ms and ignores re-clicks', async (context) => {
  await open();
  context.mock.timers.enable({ apis: ['setTimeout'] });
  const containerCalls = api.callsTo('GET', '/api/containers').length;
  const imageCalls = api.callsTo('GET', '/api/images').length;
  const button = () => findButton(wrapper, 'Refresh');
  button().element.click();
  button().element.click();
  await tick();
  assert.equal(api.callsTo('GET', '/api/containers').length, containerCalls + 1);
  assert.equal(api.callsTo('GET', '/api/images').length, imageCalls + 1);
  assert.notEqual(button().attributes('disabled'), undefined);
  assert.ok(wrapper.find('.spinning').exists());
  context.mock.timers.tick(499);
  await tick();
  assert.notEqual(button().attributes('disabled'), undefined);
  context.mock.timers.tick(1);
  await tick();
  assert.equal(button().attributes('disabled'), undefined);
});

test('Disk Reclaim opens the wizard; closing hides it and a reclaim refreshes the data', async () => {
  await open();
  assert.equal(wrapper.find('.reclaim-stub').exists(), false);
  await findButton(wrapper, 'Disk Reclaim').trigger('click');
  assert.ok(wrapper.find('.reclaim-stub').exists());
  const imageCalls = api.callsTo('GET', '/api/images').length;
  await wrapper.find('.reclaim-done').trigger('click');
  await tick();
  assert.equal(api.callsTo('GET', '/api/images').length, imageCalls + 1);
  await wrapper.find('.reclaim-close').trigger('click');
  assert.equal(wrapper.find('.reclaim-stub').exists(), false);
});

test('unmounting stops polling and ignores late engine responses', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  const g = gate();
  await open({ 'GET /api/images': () => g.hold({ body: { Items: [{ Id: 'late', Size: 1 }] } }) }, { settle: 1 });
  await tick();
  wrapper.unmount();
  wrapper = null;
  g.release();
  await tick();
  const calls = api.callsTo('GET', '/api/containers').length;
  context.mock.timers.tick(60000);
  await tick();
  assert.equal(api.callsTo('GET', '/api/containers').length, calls);
});
