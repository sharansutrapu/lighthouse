import './helpers/dom.js';
import test, { afterEach, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mount } from '@vue/test-utils';
import { createMemoryHistory, createRouter } from 'vue-router';
import { formatContainerDate, useContainers } from '../src/composables/useContainers.js';
import { secureStorage } from '../src/utils/storage.js';
import { apiStatus } from '../src/utils/apiFetch.js';
import { sharedState } from '../src/utils/sharedState.js';
import { mockApi, flush } from './helpers/mockApi.js';
import { resetDom } from './helpers/dom.js';

let api;
let wrappers = [];
let counter = 0;
const page = { template: '<div />' };

// Every test signs in with a new session so the module-level container list starts clean.
const signIn = () => secureStorage.setItem('token', `session-${(counter += 1)}-${Date.now()}`);

async function waitFor(check, label) {
  for (let i = 0; i < 500; i += 1) {
    if (check()) return;
    await flush(1);
  }
  throw new Error(`timed out waiting for ${label}`);
}

async function mountComposable(options) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:p(.*)*', component: page }],
  });
  await router.push('/');
  await router.isReady();
  let result;
  const wrapper = mount(defineComponent({
    setup() {
      result = useContainers(options);
      return () => h('div');
    },
  }), { global: { plugins: [router] } });
  wrappers.push(wrapper);
  return { result, router, wrapper };
}

const list = (...names) => names.map((name, i) => ({ id: `id-${name}`, name, state: i % 2 === 0 ? 'running' : 'exited' }));

beforeEach(() => {
  signIn();
  sharedState.toast.visible = false;
  for (const key of Object.keys(apiStatus)) delete apiStatus[key];
});

afterEach(() => {
  while (wrappers.length) wrappers.pop().unmount();
  api?.restore();
  api = null;
  mock.timers.reset();
  secureStorage.removeItem('token');
  resetDom();
});

test('formatContainerDate renders unix seconds and "N/A" for no value', () => {
  assert.equal(formatContainerDate(0), 'N/A');
  assert.equal(formatContainerDate(undefined), 'N/A');
  assert.equal(formatContainerDate(1700000000), new Date(1700000000 * 1000).toLocaleString('en-US', { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit' }));
});

test('autoPoll false reads the shared list without a polling loop; fetchContainers loads it', async () => {
  api = mockApi({ 'GET /api/containers': { body: list('web', 'db') } });
  const { result } = await mountComposable({ autoPoll: false });
  await flush(5);
  assert.equal(api.calls.length, 0, 'no automatic request');
  await result.fetchContainers();
  assert.deepEqual(result.containers.value.map((c) => c.name), ['web', 'db']);
  assert.equal(result.loading.value, false);
  assert.equal(result.runningCount.value, 1);
  assert.equal(result.stoppedCount.value, 1);
});

test('without a session no request is made and loading ends', async () => {
  api = mockApi({ 'GET /api/containers': { body: list('web') } });
  const { result } = await mountComposable({ autoPoll: false });
  secureStorage.removeItem('token');
  await result.fetchContainers();
  assert.equal(api.calls.length, 0);
  assert.equal(result.loading.value, false);
  assert.deepEqual(result.containers.value, []);
});

test('an answer that is not an array leaves an empty list', async () => {
  api = mockApi({ 'GET /api/containers': { body: { error: 'odd' } } });
  const { result } = await mountComposable({ autoPoll: false });
  await result.fetchContainers();
  assert.deepEqual(result.containers.value, []);
});

test('a failed request keeps the list and a network error is reported through apiStatus', async () => {
  api = mockApi({ 'GET /api/containers': { body: list('web') } });
  const { result } = await mountComposable({ autoPoll: false });
  await result.fetchContainers();
  api.restore();
  api = mockApi({ 'GET /api/containers': { status: 500, body: {} } });
  await result.fetchContainers();
  assert.equal(result.containers.value.length, 1, 'a server error keeps what is shown');
  api.restore();
  api = mockApi({ 'GET /api/containers': { networkError: true } });
  await result.fetchContainers();
  assert.equal(result.containers.value.length, 1);
  assert.match(apiStatus['/api/containers'].error, /could not be refreshed/);
});

test('simultaneous fetches share one request', async () => {
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  api = mockApi({ 'GET /api/containers': async () => { await held; return { body: list('web') }; } });
  const { result } = await mountComposable({ autoPoll: false });
  const first = result.fetchContainers();
  const second = result.fetchContainers();
  await waitFor(() => api.calls.length === 1, 'the request');
  release();
  await Promise.all([first, second]);
  assert.equal(api.callsTo('GET', '/api/containers').length, 1);
  assert.equal(result.containers.value.length, 1);
});

test('signing in as someone else clears the list and drops the answer of the old session', async () => {
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  let calls = 0;
  api = mockApi({
    'GET /api/containers': async () => {
      calls += 1;
      if (calls === 1) {
        await held;
        return { body: list('old-session') };
      }
      return { body: list('new-session') };
    },
  });
  const { result } = await mountComposable({ autoPoll: false });
  const stale = result.fetchContainers();
  await waitFor(() => calls === 1, 'the first request');
  signIn();
  const fresh = result.fetchContainers();
  await fresh;
  assert.deepEqual(result.containers.value.map((c) => c.name), ['new-session']);
  release();
  await stale;
  assert.deepEqual(result.containers.value.map((c) => c.name), ['new-session'], 'the late answer of the old session is ignored');
});

test('using the list under a different session starts empty', async () => {
  api = mockApi({ 'GET /api/containers': { body: list('web') } });
  const first = await mountComposable({ autoPoll: false });
  await first.result.fetchContainers();
  assert.equal(first.result.containers.value.length, 1);
  signIn();
  const second = await mountComposable({ autoPoll: false });
  assert.deepEqual(second.result.containers.value, []);
});

test('polling: the first mount starts one shared loop, unmounting the last one stops it', async () => {
  api = mockApi({ 'GET /api/containers': { body: list('web') } });
  mock.timers.enable({ apis: ['setInterval'] });
  const a = await mountComposable();
  const b = await mountComposable();
  await waitFor(() => a.result.containers.value.length === 1, 'the first load');
  assert.equal(api.callsTo('GET', '/api/containers').length, 1, 'two subscribers, one request');
  mock.timers.tick(8000);
  await waitFor(() => api.callsTo('GET', '/api/containers').length === 2, 'the poll');
  a.wrapper.unmount();
  wrappers = wrappers.filter((w) => w !== a.wrapper);
  mock.timers.tick(8000);
  await waitFor(() => api.callsTo('GET', '/api/containers').length === 3, 'the poll with one subscriber left');
  b.wrapper.unmount();
  wrappers = wrappers.filter((w) => w !== b.wrapper);
  mock.timers.tick(24000);
  await flush(5);
  assert.equal(api.callsTo('GET', '/api/containers').length, 3, 'no polling once nobody is subscribed');
});

test('navigation helpers push the logs, shell and detail routes', async () => {
  const { result, router } = await mountComposable({ autoPoll: false });
  result.goToLogs('abc');
  await flush(2);
  assert.deepEqual([router.currentRoute.value.path, router.currentRoute.value.query.c], ['/logs', 'abc']);
  result.goToShell('def');
  await flush(2);
  assert.deepEqual([router.currentRoute.value.path, router.currentRoute.value.query.c], ['/shell', 'def']);
  result.goToDetail('a b/c');
  await flush(2);
  assert.equal(router.currentRoute.value.fullPath, '/containers/a%20b%2Fc');
});

test('triggerConfirm opens the confirmation and classifies the pending action', async () => {
  const { result } = await mountComposable({ autoPoll: false });
  assert.equal(result.actionClass.value, '');
  const classes = {};
  for (const action of ['start', 'restart', 'stop', 'remove', 'inspect']) {
    result.triggerConfirm('id-1', action);
    classes[action] = result.actionClass.value;
    assert.equal(result.showConfirm.value, true);
    assert.equal(result.pendingAction.value, action);
  }
  assert.deepEqual(classes, { start: 'success', restart: 'warning', stop: 'error', remove: 'error', inspect: '' });
});

test('executeAction does nothing without a pending action', async () => {
  api = mockApi({});
  const { result } = await mountComposable({ autoPoll: false });
  assert.equal(await result.executeAction(), false);
  result.triggerConfirm('id-1', '');
  assert.equal(await result.executeAction(), false);
  assert.equal(api.calls.length, 0);
});

test('executeAction posts the action, toasts, refreshes the list and refuses to run twice at once', async () => {
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  api = mockApi({
    'POST /api/containers/:id/action': async () => { await held; return { body: {} }; },
    'GET /api/containers': { body: list('web') },
  });
  const { result } = await mountComposable({ autoPoll: false });
  result.triggerConfirm('id/1', 'restart');
  const running = result.executeAction();
  assert.equal(result.showConfirm.value, false, 'the confirmation closes at once');
  assert.equal(result.isActionLoading.value, true);
  assert.equal(await result.executeAction(), false, 'a second call while one runs is refused');
  release();
  assert.equal(await running, true);
  assert.equal(result.isActionLoading.value, false);
  const [call] = api.callsTo('POST', '/api/containers/id%2F1/action');
  assert.equal(call.body.action, 'restart');
  assert.deepEqual([sharedState.toast.title, sharedState.toast.message, sharedState.toast.type], ['Success', 'Action restart executed.', 'success']);
  assert.equal(api.callsTo('GET', '/api/containers').length, 1, 'the list is refreshed');
});

test('executeAction reports a refused action and an unreachable server', async () => {
  api = mockApi({ 'POST /api/containers/:id/action': { status: 403, body: { error: 'not permitted' } } });
  const { result } = await mountComposable({ autoPoll: false });
  result.triggerConfirm('id-1', 'stop');
  assert.equal(await result.executeAction(), false);
  assert.deepEqual([sharedState.toast.title, sharedState.toast.message, sharedState.toast.type], ['Error', 'not permitted', 'error']);

  api.restore();
  api = mockApi({ 'POST /api/containers/:id/action': { status: 500, text: '' } });
  result.triggerConfirm('id-1', 'stop');
  assert.equal(await result.executeAction(), false);
  assert.equal(sharedState.toast.message, 'Container action failed.');

  api.restore();
  api = mockApi({ 'POST /api/containers/:id/action': { networkError: true } });
  result.triggerConfirm('id-1', 'stop');
  assert.equal(await result.executeAction(), false);
  assert.equal(sharedState.toast.message, 'Container action failed. The server could not be reached.');
  assert.equal(result.isActionLoading.value, false, 'the busy flag is always released');
});
