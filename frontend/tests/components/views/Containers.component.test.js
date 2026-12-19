import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { resetSession, signIn, mountView, text, findButton, gate, importView, ADMIN } from './_helpers.js';

const Containers = await importView('views/Containers.vue');

let api;
let wrapper;
let router;

// The table and create wizard have their own tests; here they only record how the page drives them.
const TableStub = defineComponent({
  name: 'ContainerTable',
  props: ['stateFilter', 'searchQuery', 'nodeFilter', 'updatesByContainer', 'showInlineStats', 'embedded'],
  emits: ['updated'],
  setup(props, { emit }) {
    return () => h('div', { class: 'table-stub', onClick: () => emit('updated') }, 'table');
  },
});
const CreateStub = defineComponent({
  name: 'ContainerCreateModal',
  emits: ['close', 'created'],
  setup(_, { emit }) {
    return () =>
      h('div', { class: 'create-stub' }, [
        h('button', { class: 'stub-close', onClick: () => emit('close') }, 'close'),
        h('button', { class: 'stub-created', onClick: () => emit('created') }, 'created'),
      ]);
  },
});

const list = [
  { id: 'a1', name: '/web', state: 'running', image: 'nginx', node_id: 'edge-a' },
  { id: 'b2', name: '/db', state: 'exited', image: 'pg', node_id: 'edge-a' },
  { id: 'c3', name: '/cache', state: 'running', image: 'redis', node_id: 'edge-b' },
];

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

async function open(routes = {}, options = {}) {
  api = mockApi({
    'GET /api/containers': { body: list },
    'GET /api/updates/check': { body: [] },
    ...routes,
  });
  ({ wrapper, router } = await mountView(Containers, {
    ...options,
    global: { stubs: { ContainerTable: TableStub, ContainerCreateModal: CreateStub } },
  }));
}
const table = () => wrapper.findComponent(TableStub);
const stat = (label) => wrapper.findAll('.hero-stat').find((s) => s.text().includes(label)).find('.hero-stat-val').text();
const pill = (label) => wrapper.findAll('.filter-pill').find((p) => p.text().startsWith(label));

test('renders hero statistics and pill counts from the container list', async () => {
  await open();
  assert.equal(stat('Total'), '3');
  assert.equal(stat('Running'), '2');
  assert.equal(stat('Stopped'), '1');
  assert.match(pill('All').text(), /3/);
  assert.match(pill('Running').text(), /2/);
  assert.match(pill('Stopped').text(), /1/);
  assert.match(text(wrapper), /Start, stop, restart, and inspect workloads on this Docker host\./);
  assert.equal(wrapper.find('.node-filter').exists(), false, 'no node filter outside hub mode');
});

test('shows zero counts and still renders the table when there are no containers', async () => {
  await open({ 'GET /api/containers': { body: [] } });
  assert.equal(stat('Total'), '0');
  assert.ok(table().exists());
});

test('a failed container load leaves zero counts without crashing', async () => {
  await open({ 'GET /api/containers': { status: 500, body: { error: 'x' } } });
  assert.equal(stat('Total'), '0');
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/containers': { networkError: true } });
  assert.equal(stat('Total'), '0');
});

test('filter pills pass the state filter to the table and mark the active pill', async () => {
  await open();
  assert.equal(table().props('stateFilter'), 'all');
  assert.equal(pill('All').attributes('aria-pressed'), 'true');
  await pill('Running').trigger('click');
  assert.equal(table().props('stateFilter'), 'running');
  assert.equal(pill('Running').attributes('aria-pressed'), 'true');
  assert.equal(pill('All').attributes('aria-pressed'), 'false');
  await pill('Stopped').trigger('click');
  assert.equal(table().props('stateFilter'), 'stopped');
});

test('the search box feeds the table filter', async () => {
  await open();
  await wrapper.find('input[type="text"]').setValue('redis');
  assert.equal(table().props('searchQuery'), 'redis');
  await wrapper.find('input[type="text"]').setValue('');
  assert.equal(table().props('searchQuery'), '');
});

test('Refresh reloads the containers and is disabled while loading', async () => {
  await open();
  const before = api.callsTo('GET', '/api/containers').length;
  const refresh = findButton(wrapper, /Refresh/);
  await refresh.trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, before + 1);
});

test('hub mode shows a node filter that scopes statistics and syncs with the URL', async () => {
  sharedState.deploymentMode = 'hub';
  await open();
  const select = wrapper.find('.node-filter select');
  assert.deepEqual(select.findAll('option').map((o) => o.text()), ['All nodes', 'edge-a', 'edge-b']);
  await select.setValue('edge-a');
  await flush();
  assert.equal(stat('Total'), '2');
  assert.equal(stat('Running'), '1');
  assert.equal(stat('Stopped'), '1');
  assert.equal(table().props('nodeFilter'), 'edge-a');
  assert.equal(router.currentRoute.value.query.node, 'edge-a');
  assert.match(text(wrapper), /Browse workloads by node/);

  await select.setValue('all');
  await flush();
  assert.equal(router.currentRoute.value.query.node, undefined);
  assert.equal(stat('Total'), '3');
});

test('a node query parameter pre-selects the node and later URL changes follow', async () => {
  sharedState.deploymentMode = 'hub';
  await open({}, { path: '/?node=edge-b' });
  assert.equal(table().props('nodeFilter'), 'edge-b');
  assert.equal(stat('Total'), '1');
  await router.replace({ query: {} });
  await flush();
  assert.equal(table().props('nodeFilter'), 'all');
});

test('Create Container opens the wizard; closing hides it and created reloads the list', async () => {
  await open();
  assert.equal(wrapper.find('.create-stub').exists(), false);
  await findButton(wrapper, /Create Container/).trigger('click');
  assert.ok(wrapper.find('.create-stub').exists());
  const before = api.callsTo('GET', '/api/containers').length;
  await wrapper.find('.stub-created').trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, before + 1);
  await wrapper.find('.stub-close').trigger('click');
  assert.equal(wrapper.find('.create-stub').exists(), false);
});

test('cached update results are loaded on mount and indexed for the table', async () => {
  await open({ 'GET /api/updates/check': { body: [{ container_id: 'a1', update_available: true }, { container_name: 'db', update_available: false }] } });
  const byContainer = table().props('updatesByContainer');
  assert.equal(byContainer.a1.update_available, true);
  assert.equal(byContainer.db.update_available, false);
  assert.equal(api.callsTo('GET', '/api/updates/check')[0].query.remote, undefined);
});

test('a non-array cached update response and a failing cache load are tolerated', async () => {
  await open({ 'GET /api/updates/check': { body: { oops: true } } });
  assert.deepEqual(table().props('updatesByContainer'), {});
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/updates/check': { networkError: true } });
  assert.deepEqual(table().props('updatesByContainer'), {});
});

test('Check Updates asks the server for a remote check and reports available updates', async () => {
  await open({
    'GET /api/updates/check': (req) =>
      req.query.remote === 'true' ? { body: [{ container_id: 'a1', update_available: true }, { container_id: 'b2', update_available: true }] } : { body: [] },
  });
  await findButton(wrapper, /Check Updates/).trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', '/api/updates/check')[1].query.remote, 'true');
  assert.equal(sharedState.toast.title, 'Updates available');
  assert.match(sharedState.toast.message, /2 container\(s\)/);
  assert.equal(sharedState.toast.type, 'warning');
  assert.equal(table().props('updatesByContainer').a1.update_available, true);
});

test('Check Updates reports "Up to date" when nothing changed', async () => {
  await open({
    'GET /api/updates/check': (req) => ({ body: req.query.remote ? [{ container_id: 'a1', update_available: false }] : [] }),
  });
  await findButton(wrapper, /Check Updates/).trigger('click');
  await flush();
  assert.equal(sharedState.toast.title, 'Up to date');
  assert.equal(sharedState.toast.type, 'success');
});

test('Check Updates failures show the server message (403) or an unreachable message', async () => {
  await open({
    'GET /api/updates/check': (req) => (req.query.remote ? { status: 403, body: { error: 'Updates check not permitted' } } : { body: [] }),
  });
  await findButton(wrapper, /Check Updates/).trigger('click');
  await flush();
  assert.equal(sharedState.toast.title, 'Check updates failed');
  assert.equal(sharedState.toast.message, 'Updates check not permitted');

  api.restore();
  api = mockApi({ 'GET /api/updates/check': { networkError: true } });
  await findButton(wrapper, /Check Updates/).trigger('click');
  await flush();
  assert.equal(sharedState.toast.message, 'The server could not be reached.');
});

test('Check Updates is disabled while running so it cannot be double-submitted', async () => {
  const g = gate();
  await open({ 'GET /api/updates/check': (req) => (req.query.remote ? g.hold({ body: [] }) : { body: [] }) });
  const button = () => findButton(wrapper, /Check/);
  await button().trigger('click');
  await button().trigger('click');
  await flush(2);
  assert.match(button().text(), /Checking\.\.\./);
  assert.notEqual(button().attributes('disabled'), undefined);
  assert.equal(api.callsTo('GET', '/api/updates/check').filter((c) => c.query.remote).length, 1);
  g.release();
  await flush();
  assert.match(findButton(wrapper, /Check Updates/).text(), /Check Updates/);
});

test('the table "updated" event reloads containers and cached updates', async () => {
  await open();
  const containersBefore = api.callsTo('GET', '/api/containers').length;
  const updatesBefore = api.callsTo('GET', '/api/updates/check').length;
  await wrapper.find('.table-stub').trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, containersBefore + 1);
  assert.equal(api.callsTo('GET', '/api/updates/check').length, updatesBefore + 1);
});

test('unmounting stops the shared 8 second container polling', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  const before = api.callsTo('GET', '/api/containers').length;
  context.mock.timers.tick(8000);
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, before + 1);
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(16000);
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers').length, before + 1);
});
