import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import Logs from '../../../src/views/Logs.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { resetSession, signIn, mountView, text, ADMIN } from './_helpers.js';

const ViewerStub = defineComponent({
  name: 'LogViewer',
  props: ['container', 'showClose'],
  emits: ['close', 'stats'],
  setup(props, { emit }) {
    return () =>
      h('div', { class: 'viewer-stub', 'data-id': props.container.id }, [
        h('button', { class: 'viewer-close', onClick: () => emit('close') }, 'x'),
        h('button', { class: 'viewer-stats', onClick: () => emit('stats', { id: props.container.id, cpu: 12.5, memory: 2048 }) }, 's'),
      ]);
  },
});

const web = { id: 'aaaaaaaaaaaa1111', name: 'web', image: 'nginx', state: 'running', cpu: 1.5, memory: 1024 };
const db = { id: 'bbbbbbbbbbbb2222', name: 'db', image: 'postgres', state: 'running', cpu: 0, memory: 0 };
const cache = { id: 'cccccccccccc3333', name: 'cache', image: 'redis', state: 'exited' };
const platform = { id: 'dddddddddddd4444', name: 'zz-lighthouse', image: 'lh', state: 'running', is_platform: true };
const remote = { id: 'eeeeeeeeeeee5555', name: 'remote', image: 'x', state: 'running', node_id: 'edge-1', capabilities: { logs: false, stats: false } };

let api;
let wrapper;
let router;

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

async function open({ path = '/logs', containers = [web, db, cache, platform], routes = {} } = {}) {
  api = mockApi({ 'GET /api/containers': { body: containers }, ...routes });
  ({ wrapper, router } = await mountView(Logs, { path, global: { stubs: { LogViewer: ViewerStub } } }));
}
const cards = () => wrapper.findAll('.resource-card');
const viewers = () => wrapper.findAll('.viewer-stub').map((v) => v.attributes('data-id'));
const card = (name) => cards().find((c) => c.find('.card-name').text().startsWith(name));
const names = () => cards().map((c) => c.find('.card-name').text().replace(/[^\w-]/g, '').replace(/PLATFORM$/, ''));

test('lists containers with platform containers first, then alphabetically', async () => {
  await open();
  assert.deepEqual(names(), ['zz-lighthouse', 'cache', 'db', 'web']);
  assert.match(card('web').text(), /nginx/);
  assert.match(card('web').text(), /1\.50%/);
  assert.match(card('web').text(), /1KB/);
  assert.equal(card('cache').find('.stats-peek-inline').exists(), false, 'stopped containers show no stats');
  assert.match(text(wrapper), /Ready for Insight\?/);
  assert.equal(viewers().length, 0);
});

test('search filters by name or image and shows an empty message when nothing matches', async () => {
  await open();
  const input = wrapper.find('input[aria-label="Search containers"]');
  await input.setValue('POSTGRES');
  assert.equal(cards().length, 1);
  assert.match(cards()[0].text(), /db/);
  await input.setValue('nothing-here');
  assert.match(text(wrapper), /No containers found/);
  await input.setValue('');
  assert.equal(cards().length, 4);
});

test('an empty list shows the empty message', async () => {
  await open({ containers: [] });
  assert.match(text(wrapper), /No containers found/);
});

test('a failed heartbeat keeps the last known list', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  assert.equal(cards().length, 4);
  api.restore();
  api = mockApi({ 'GET /api/containers': { networkError: true } });
  context.mock.timers.tick(10000);
  await flush();
  assert.equal(cards().length, 4);
  api.restore();
  api = mockApi({ 'GET /api/containers': { status: 500, body: { error: 'x' } } });
  context.mock.timers.tick(10000);
  await flush();
  assert.equal(cards().length, 4);
});

test('clicking a container opens its stream and writes the selection to the URL; clicking again closes it', async () => {
  await open();
  await card('web').trigger('click');
  assert.deepEqual(viewers(), [web.id]);
  assert.equal(card('web').attributes('aria-pressed'), 'true');
  await flush();
  assert.equal(router.currentRoute.value.query.c, web.id);
  assert.equal(wrapper.find('.logs-grid').classes().includes('grid-single'), true);

  await card('db').trigger('click');
  assert.deepEqual(viewers(), [db.id], 'single view replaces the selection');
  await card('db').trigger('click');
  assert.deepEqual(viewers(), []);
  await flush();
  assert.equal(router.currentRoute.value.query.c, undefined);
});

test('Enter and Space on a focused card toggle the stream', async () => {
  await open();
  await card('web').trigger('keydown', { key: 'Enter' });
  assert.deepEqual(viewers(), [web.id]);
  await card('web').trigger('keydown', { key: ' ' });
  assert.deepEqual(viewers(), []);
  await card('web').trigger('keydown', { key: 'a' });
  assert.deepEqual(viewers(), []);
});

test('split view keeps at most two streams, dropping the oldest first', async () => {
  await open();
  await wrapper.find('button[aria-label="Toggle split view"]').trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.query.split, 'true');
  assert.equal(wrapper.find('button[aria-label="Toggle split view"]').attributes('aria-pressed'), 'true');
  await card('web').trigger('click');
  await card('db').trigger('click');
  assert.deepEqual(viewers(), [web.id, db.id]);
  assert.ok(wrapper.find('.logs-grid').classes().includes('grid-dual'));
  await card('cache').trigger('click');
  assert.deepEqual(viewers(), [db.id, cache.id]);
  await card('db').trigger('click');
  assert.deepEqual(viewers(), [cache.id]);

  await wrapper.find('button[aria-label="Toggle split view"]').trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.query.split, undefined);
});

test('the viewer close button removes only that stream', async () => {
  await open({ path: `/logs?c=${web.id},${db.id}&split=true` });
  assert.deepEqual(viewers(), [web.id, db.id]);
  await wrapper.findAll('.viewer-close')[0].trigger('click');
  assert.deepEqual(viewers(), [db.id]);
  await flush();
  assert.equal(router.currentRoute.value.query.c, db.id);
});

test('URL selection accepts exact ids and unique 12 character prefixes only', async () => {
  const twin1 = { id: 'ffffffffffff0001', name: 't1', image: 'i', state: 'running' };
  const twin2 = { id: 'ffffffffffff0002', name: 't2', image: 'i', state: 'running' };
  await open({ containers: [web, twin1, twin2], path: '/logs?c=aaaaaaaaaaaa,ffffffffffff,aaaa' });
  assert.deepEqual(viewers(), [web.id], 'ambiguous and short prefixes are ignored');
});

test('streams from nodes without log support are refused with a notice', async () => {
  await open({ containers: [web, remote] });
  assert.ok(card('remote').classes().includes('unavailable'));
  assert.match(card('remote').text(), /Summary only/);
  await card('remote').trigger('click');
  assert.equal(viewers().length, 0);
  assert.equal(sharedState.toast.title, 'Remote workload');
  assert.match(sharedState.toast.message, /edge-1/);
  assert.equal(sharedState.toast.type, 'info');
});

test('a URL that points at an unsupported container opens nothing', async () => {
  await open({ containers: [web, remote], path: `/logs?c=${remote.id}` });
  assert.equal(viewers().length, 0);
});

test('hub mode labels each container with its node', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub-1';
  await open({ containers: [web, { ...db, node_id: 'edge-2' }] });
  assert.deepEqual(wrapper.findAll('.node-tag').map((n) => n.text()).sort(), ['edge-2', 'hub-1']);
});

test('external URL changes update the selection', async () => {
  await open();
  await router.push(`/logs?c=${db.id}`);
  await flush();
  assert.deepEqual(viewers(), [db.id]);
  await router.push('/logs');
  await flush();
  assert.deepEqual(viewers(), []);
});

test('hovering a container polls live stats every 6 seconds and stops on mouseleave', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  let cpu = 10;
  await open({ routes: { 'GET /api/containers/:id/stats-now': () => ({ body: { cpu: cpu++, memory: 4096 } }) } });
  await card('web').trigger('mouseenter');
  await flush();
  assert.equal(api.callsTo('GET', `/api/containers/${web.id}/stats-now`).length, 1);
  assert.match(card('web').text(), /10\.00%.*4KB/);
  assert.ok(card('web').find('.text-live').exists());
  context.mock.timers.tick(6000);
  await flush();
  assert.equal(api.callsTo('GET', `/api/containers/${web.id}/stats-now`).length, 2);
  assert.match(card('web').text(), /11\.00%/);

  await card('web').trigger('mouseleave');
  context.mock.timers.tick(30000);
  await flush();
  assert.equal(api.callsTo('GET', `/api/containers/${web.id}/stats-now`).length, 2);
  assert.equal(card('web').find('.text-live').exists(), false);
});

test('hover stats are skipped for containers without stats capability and tolerate failures', async () => {
  const noStats = { ...web, id: 'gggggggggggg6666', name: 'nostats', capabilities: { stats: false } };
  await open({ containers: [web, noStats], routes: { 'GET /api/containers/:id/stats-now': { status: 500, body: {} } } });
  await card('nostats').trigger('mouseenter');
  await flush();
  assert.equal(api.callsTo('GET', `/api/containers/${noStats.id}/stats-now`).length, 0);
  await card('web').trigger('mouseenter');
  await flush();
  assert.equal(api.callsTo('GET', `/api/containers/${web.id}/stats-now`).length, 1);
  assert.match(card('web').text(), /web/);
});

test('a late stats answer for a container that is no longer hovered is ignored', async () => {
  let release;
  const held = new Promise((r) => { release = r; });
  await open({
    routes: {
      [`GET /api/containers/${web.id}/stats-now`]: async () => {
        await held;
        return { body: { cpu: 99, memory: 1 } };
      },
    },
  });
  await card('web').trigger('mouseenter');
  await card('web').trigger('mouseleave');
  release();
  await flush();
  assert.doesNotMatch(card('web').text(), /99\.00%/);
});

test('stats pushed by a viewer update the hovered container only', async () => {
  await open({ path: `/logs?c=${web.id}`, routes: { 'GET /api/containers/:id/stats-now': { body: { cpu: 5, memory: 1024 } } } });
  await card('web').trigger('mouseenter');
  await flush();
  await wrapper.find('.viewer-stats').trigger('click');
  assert.match(card('web').text(), /12\.50%.*2KB/);
});

test('the container list is refreshed every 10 seconds and polling stops on unmount', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  assert.equal(api.callsTo('GET', '/api/containers').length, 1);
  context.mock.timers.tick(10000);
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, 2);
  await card('web').trigger('mouseenter');
  await flush();
  const statsCalls = api.callsTo('GET', `/api/containers/${web.id}/stats-now`).length;
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(60000);
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, 2);
  assert.equal(api.callsTo('GET', `/api/containers/${web.id}/stats-now`).length, statsCalls);
});

test('a container response arriving after unmount is discarded', async () => {
  let release;
  const held = new Promise((r) => { release = r; });
  api = mockApi({ 'GET /api/containers': async () => { await held; return { body: [web] }; } });
  ({ wrapper, router } = await mountView(Logs, { path: `/logs?c=${web.id}`, settle: 3, global: { stubs: { LogViewer: ViewerStub } } }));
  wrapper.unmount();
  wrapper = null;
  release();
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, 1);
});

test('sidebar collapse and reopen controls work', async () => {
  await open();
  const layout = () => wrapper.find('.logs-container-layout');
  assert.equal(layout().classes().includes('sidebar-collapsed'), false);
  await wrapper.find('button[aria-label="Collapse sidebar"]').trigger('click');
  assert.ok(layout().classes().includes('sidebar-collapsed'));
  await wrapper.find('button[aria-label="Open resources sidebar"]').trigger('click');
  assert.equal(layout().classes().includes('sidebar-collapsed'), false);
  await wrapper.find('button[aria-label="Collapse sidebar"]').trigger('click');
  assert.ok(wrapper.find('.hero-actions').exists());
  await wrapper.find('.hero-actions button').trigger('click');
  assert.equal(layout().classes().includes('sidebar-collapsed'), false);
});

test('the theme toggle switches the shared theme', async () => {
  await open();
  const before = sharedState.theme;
  await wrapper.find('button[aria-label="Toggle theme"]').trigger('click');
  assert.notEqual(sharedState.theme, before);
  await wrapper.find('button[aria-label="Toggle theme"]').trigger('click');
  assert.equal(sharedState.theme, before);
});

test('the dashboard back links point at /dashboard', async () => {
  await open();
  assert.ok(wrapper.findAll('a').every((a) => a.attributes('href') === '/dashboard'));
});
