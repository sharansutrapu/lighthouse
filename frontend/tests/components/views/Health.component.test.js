import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  resetSession, signIn, mountView, text, findButton, gate, byId, dialogEl, setEl, submitEl, pressKey, bodyButton, importView, ADMIN,
} from './_helpers.js';

const Health = await importView('views/Health.vue');

const GB = 1024 ** 3;
const MB = 1024 ** 2;
let api;
let wrapper;
let router;

const minutesAgo = (m) => new Date(Date.now() - m * 60000).toISOString();
const sample = (m, extra = {}) => ({
  timestamp: minutesAgo(m), cpu: 10, memory: 2 * GB, net_rx_rate: 2 * MB, net_tx_rate: 1 * MB, disk_read_rate: 4 * MB, disk_write_rate: 0, ...extra,
});
const history = [sample(50, { cpu: 10, memory: 1 * GB }), sample(30, { cpu: 30, memory: 3 * GB }), sample(10, { cpu: 20, memory: 2 * GB })];

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN, { can_view_system_health: true });
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

const baseRoutes = () => ({
  'GET /api/system/history': { body: history },
  'GET /api/system/storage': { body: { used_bytes: 5 * GB, total_bytes: 20 * GB } },
  'GET /api/system/info': { body: { docker_version: '24.0.7', compose_version: 'Unknown' } },
  'GET /api/containers': { body: [{ id: 'a', state: 'running' }, { id: 'b', state: 'exited' }, { id: 'c', state: 'running', is_remote: true }] },
});
async function open(routes = {}, options = {}) {
  api = mockApi({ ...baseRoutes(), ...routes });
  ({ wrapper, router } = await mountView(Health, options));
}
const stat = (label) => wrapper.findAll('.page-metric-card').find((c) => c.find('.stat-label').text() === label).find('.stat-value').text();
const select = () => wrapper.find('select[aria-label="Time range"]');
const refresh = () => findButton(wrapper, /Refresh/);
const historyCalls = () => api.callsTo('GET', '/api/system/history');

test('renders metrics, storage, container counts and engine versions', async () => {
  await open();
  assert.equal(stat('Avg CPU load'), '20.0%');
  assert.equal(stat('Peak CPU spike'), '30.0%');
  assert.equal(stat('Avg memory'), '2.00 GB');
  assert.equal(stat('Peak memory'), '3.00 GB');
  assert.equal(stat('Avg Rx / Tx'), '2.0 / 1.0 MB/s');
  assert.equal(stat('Avg R / W'), '4.0 / 0.0 MB/s');
  assert.equal(stat('System wide'), '5GB / 20GB');
  assert.equal(stat('Running Containers'), '2 / 3');
  assert.match(text(wrapper), /System health/);
  assert.match(text(wrapper), /Docker v24\.0\.7 · Compose unknown/);
  assert.equal(wrapper.findAll('.chart-stub').length, 4);
  assert.equal(wrapper.find('.chart-stub').attributes('data-labels'), '61');
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('requests the default 24 hour window plus storage and system info with the session token', async () => {
  await open();
  assert.equal(historyCalls().length, 1);
  assert.deepEqual(historyCalls()[0].query, { duration: '24h' });
  assert.equal(api.callsTo('GET', '/api/system/storage').length, 1);
  assert.equal(api.callsTo('GET', '/api/system/info').length, 1);
  assert.match(historyCalls()[0].headers.authorization, /^Bearer /);
});

test('with no samples the cards show zeroes and empty charts are still drawn', async () => {
  await open({ 'GET /api/system/history': { body: [] } });
  assert.equal(stat('Avg CPU load'), '0%');
  assert.equal(stat('Avg Rx / Tx'), '0.0 / 0.0 MB/s');
  assert.equal(wrapper.findAll('.chart-stub').length, 4);
});

test('chart placeholders are shown until the first history arrives', async () => {
  const g = gate();
  await open({ 'GET /api/system/history': () => g.hold({ body: history }) }, { settle: 3 });
  assert.equal(wrapper.findAll('.chart-placeholder').length, 4);
  assert.equal(wrapper.findAll('.chart-stub').length, 0);
  g.release();
  await flush();
  assert.equal(wrapper.findAll('.chart-placeholder').length, 0);
});

test('partial coverage is announced', async () => {
  await open();
  assert.match(text(wrapper), /Showing 50m of data/);
});

test('full coverage hides the partial hint', async () => {
  await open({ 'GET /api/system/history': { body: [sample(60 * 24 * 0.99 * 60 / 60)] } });
  assert.doesNotMatch(text(wrapper), /Showing/);
});

test('history load failures are shown (403, 500 with no JSON, network) while the page stays usable', async () => {
  await open({ 'GET /api/system/history': { status: 403, body: { error: 'System health is not available to you' } } });
  assert.match(wrapper.find('[role="alert"]').text(), /not available to you/);
  assert.equal(stat('Avg CPU load'), '0%');
  assert.equal(stat('System wide'), '5GB / 20GB', 'storage still loads');

  api.restore();
  api = mockApi({ ...baseRoutes(), 'GET /api/system/history': { status: 500, text: 'boom' } });
  await refresh().trigger('click');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to load system history \(HTTP 500\)/);

  api.restore();
  api = mockApi({ ...baseRoutes(), 'GET /api/system/history': { networkError: true } });
  await refresh().trigger('click');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /The server could not be reached/);

  api.restore();
  api = mockApi(baseRoutes());
  await refresh().trigger('click');
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false, 'a successful refresh clears the error');
});

test('Refresh is disabled and relabelled while loading and cannot double fetch', async () => {
  const g = gate();
  await open({ 'GET /api/system/history': () => g.hold({ body: history }) }, { settle: 3 });
  assert.match(refresh().text(), /Refreshing\.\.\./);
  assert.notEqual(refresh().attributes('disabled'), undefined);
  refresh().element.click();
  assert.equal(historyCalls().length, 1, 'disabled button does not trigger a second fetch');
  g.release();
  await flush();
  assert.match(refresh().text(), /Refresh/);
  assert.equal(refresh().attributes('disabled'), undefined);
});

test('changing the time range refetches with the new duration and updates the URL', async () => {
  await open();
  await select().setValue(168);
  await flush();
  assert.equal(historyCalls().at(-1).query.duration, '168h');
  assert.equal(router.currentRoute.value.query.range, '168');
  await select().setValue(1);
  await flush();
  assert.equal(historyCalls().at(-1).query.duration, '1h');
});

test('a range from the URL is applied on load; unknown values are ignored', async () => {
  await open({}, { path: '/health?range=168' });
  assert.equal(historyCalls()[0].query.duration, '168h');
  assert.equal(select().element.value, '168');

  wrapper.unmount();
  api.restore();
  await open({}, { path: '/health?range=999' });
  assert.equal(historyCalls()[0].query.duration, '24h');
});

test('a valid custom range from the URL queries from/to; a reversed one is ignored', async () => {
  await open({}, { path: '/health?range=custom&start=2026-01-01&end=2026-01-03' });
  assert.deepEqual(historyCalls()[0].query, { from: '2026-01-01T00:00:00Z', to: '2026-01-03T23:59:59Z' });
  assert.match(select().findAll('option').at(-1).text(), /2026-01-01 → 2026-01-03/);

  wrapper.unmount();
  api.restore();
  await open({}, { path: '/health?range=custom&start=2026-02-01&end=2026-01-03' });
  assert.equal(historyCalls()[0].query.duration, '24h');
});

test('custom range modal: validation errors, apply and URL sync', async () => {
  await open();
  await select().setValue('custom');
  assert.ok(dialogEl());
  assert.match(dialogEl().textContent, /Custom Range/);
  assert.equal(byId('health-range-start').max, new Date().toISOString().split('T')[0]);

  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Select both dates/);

  setEl('health-range-start', '2026-03-10');
  setEl('health-range-end', '2026-03-01');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /start date must be on or before the end date/);
  assert.equal(historyCalls().length, 1, 'nothing is fetched for an invalid range');

  setEl('health-range-end', '2026-03-12');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.equal(dialogEl(), null);
  assert.deepEqual(historyCalls().at(-1).query, { from: '2026-03-10T00:00:00Z', to: '2026-03-12T23:59:59Z' });
  assert.equal(router.currentRoute.value.query.range, 'custom');
  assert.equal(router.currentRoute.value.query.start, '2026-03-10');
  assert.equal(router.currentRoute.value.query.end, '2026-03-12');
  assert.doesNotMatch(text(wrapper), /Showing/, 'custom ranges are never "partial"');
});

test('cancelling or escaping the custom range modal restores the previous range without fetching', async () => {
  await open();
  await select().setValue(6);
  await flush();
  const calls = historyCalls().length;
  for (const dismiss of [() => bodyButton('Cancel').click(), () => pressKey('Escape'), () => document.body.querySelector('.modal-overlay').click()]) {
    await select().setValue('custom');
    assert.ok(dialogEl());
    dismiss();
    await flush();
    assert.equal(dialogEl(), null);
    assert.equal(select().element.value, '6');
  }
  assert.equal(historyCalls().length, calls);
});

test('hub mode scopes the request to the local node and shows hub wording', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub 1';
  await open();
  assert.equal(historyCalls()[0].query.node_id, 'hub 1');
  assert.match(text(wrapper), /Hub health/);
  assert.match(text(wrapper), /for hub 1/);
  assert.match(text(wrapper), /Hub environment: Docker v24\.0\.7/);
  assert.equal(stat('Hub node'), '5GB / 20GB');
  assert.equal(stat('Running Containers'), '1 / 2', 'remote containers are not counted on the hub');
});

test('a slow response for an older range cannot overwrite a newer one', async () => {
  const slow = gate();
  await open({
    'GET /api/system/history': (req) =>
      req.query.duration === '24h' && historyCalls().length > 1 ? { body: history } : { body: history },
  });
  api.restore();
  api = mockApi({
    ...baseRoutes(),
    'GET /api/system/history': (req) => (req.query.duration === '6h' ? slow.hold({ body: [sample(5, { cpu: 99 })] }) : { body: [sample(5, { cpu: 1 })] }),
  });
  await select().setValue(6);
  await flush();
  await select().setValue(12);
  await flush();
  assert.equal(stat('Avg CPU load'), '1.0%');
  slow.release();
  await flush();
  assert.equal(stat('Avg CPU load'), '1.0%', 'the late 6h answer is discarded');
});

test('ranges that slide with time are refreshed every minute, unless the tab is hidden', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  context.mock.timers.tick(60000);
  await flush();
  assert.equal(historyCalls().length, 2);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  try {
    context.mock.timers.tick(60000);
    await flush();
    assert.equal(historyCalls().length, 2, 'no refresh while hidden');
  } finally {
    delete document.hidden;
  }
});

test('custom ranges are not refreshed periodically and polling stops after unmount', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open({}, { path: '/health?range=custom&start=2026-01-01&end=2026-01-02' });
  const calls = historyCalls().length;
  context.mock.timers.tick(180000);
  await flush();
  assert.equal(historyCalls().length, calls);

  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(180000);
  await flush();
  assert.equal(historyCalls().length, calls);
});

test('the application theme changes rebuild the charts without refetching', async () => {
  await open();
  const calls = historyCalls().length;
  sharedState.theme = sharedState.theme === 'dark' ? 'light' : 'dark';
  await flush();
  assert.equal(historyCalls().length, calls);
  assert.equal(wrapper.findAll('.chart-stub').length, 4);
});

test('a response arriving after unmount is discarded', async () => {
  const g = gate();
  await open({ 'GET /api/system/history': () => g.hold({ body: history }) }, { settle: 3 });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.equal(historyCalls().length, 1);
});
