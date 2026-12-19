import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import CrashDetailView from '../../../src/features/crashes/CrashDetailView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, button, settle, signIn, signOut, text } from './_helpers.js';

const Blank = { render: () => null };
let api;
let wrapper;
let router;

const ago = (ms) => new Date(Date.now() - ms).toISOString();
const MINIMAL = { id: 9, container_name: 'web', reason: 'exit', exit_code: 1 };

async function setup({ report = MINIMAL, routes = {}, user = null, perm = false } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  sharedState.currentUser = user;
  sharedState.envRestartPermission = perm;
  api = mockApi({
    'GET /api/crashes/:id': { body: report },
    'GET /api/containers': { body: [{ id: 'c-web', name: 'web' }] },
    ...routes,
  });
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/crashes', component: Blank },
      { path: '/crashes/:id', component: CrashDetailView },
      { path: '/containers/:id', component: Blank },
    ],
  });
  router.push('/crashes/9');
  await router.isReady();
  wrapper = mount(CrashDetailView, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}
const admin = { id: 1, is_admin: true };

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  sharedState.currentUser = null;
  sharedState.envRestartPermission = false;
  resetDom();
});

test('a bare-bones report renders without optional sections or invalid-date text', async () => {
  await setup();
  const page = text();
  assert.doesNotMatch(page, /Invalid Date|NaN|undefined|null/);
  assert.equal($('section[aria-label="Environment"]'), null);
});

test('timeline minutes tolerate missing or unparseable dates', async () => {
  await setup({
    report: {
      ...MINIMAL,
      finished_at: 'garbage',
      created_at: ago(60_000),
      started_at: 'also garbage',
      recent_changes: [{ kind: 'operation', action: 'container.restart', time: 'bad', summary: 'restarted' }],
    },
  });
  assert.doesNotMatch(text(), /Invalid Date|NaN/);
  assert.match(text(), /restarted/);
});

test('a health check without a log lists no probe results, and the timeline falls back to the report time', async () => {
  await setup({
    report: {
      ...MINIMAL,
      created_at: ago(5 * 60_000),
      health: { status: 'unhealthy', failing_streak: 2 },
      recent_changes: [{ kind: 'operation', action: 'container.stop', time: ago(10 * 60_000), summary: 'stopped web' }],
    },
  });
  const page = text();
  assert.match(page, /unhealthy/i);
  assert.match(page, /stopped web/);
  assert.match(page, /\d+ ?(m|min)\w* before|\d+s before/);
});

test('a change within the last seconds is timed in seconds and an older one in minutes', async () => {
  await setup({
    report: {
      ...MINIMAL,
      finished_at: ago(0),
      recent_changes: [
        { kind: 'operation', action: 'a', status: 'failed', actor: 'bob', time: ago(30_000), summary: 'recent one' },
        { kind: 'operation', action: 'b', time: ago(20 * 60_000), summary: 'older one' },
      ],
    },
  });
  const page = text();
  assert.match(page, /\d+s before/);
  assert.match(page, /\d+ ?min.* before|\d+m before/);
  assert.match(page, /by bob/);
  assert.match(page, /failed/);
});

test('the restart dry run failing without a report shows the server error', async () => {
  await setup({
    user: admin,
    perm: true,
    routes: { 'POST /api/operations/container.restart/run': { status: 500, body: { error: 'operations engine down' } } },
  });
  button('Restart…').click();
  await settle();
  assert.match(text(), /operations engine down/);
});

test('a restart refused by the dry run without a message shows a generic reason', async () => {
  await setup({
    user: admin,
    perm: true,
    routes: { 'POST /api/operations/container.restart/run': { body: { run: { status: 'blocked' } } } },
  });
  button('Restart…').click();
  await settle();
  assert.match(text(), /The restart cannot run\./);
});

test('a failed restart shows the run message', async () => {
  await setup({
    user: admin,
    perm: true,
    routes: {
      'POST /api/operations/container.restart/run': (req) => (req.json.dry_run
        ? { body: { run: { status: 'dry_run' }, plan: 'Would restart web' } }
        : { status: 500, body: { run: { status: 'failed', message: 'Container would not start' } } }),
    },
  });
  button('Restart…').click();
  await settle();
  button('Confirm restart').click();
  await settle();
  assert.match(text(), /Container would not start/);
  assert.equal(button('Confirm restart').disabled, true, 'a failed restart cannot be confirmed again');
});

test('a failed restart without a run shows the server error', async () => {
  await setup({
    user: admin,
    perm: true,
    routes: {
      'POST /api/operations/container.restart/run': (req) => (req.json.dry_run
        ? { body: { run: { status: 'dry_run' }, plan: 'Would restart web' } }
        : { status: 500, body: { error: 'daemon exploded' } }),
    },
  });
  button('Restart…').click();
  await settle();
  button('Confirm restart').click();
  await settle();
  assert.match(text(), /daemon exploded/);
});

test('a successful restart without a result message uses the default toast text', async () => {
  await setup({
    user: admin,
    perm: true,
    routes: {
      'POST /api/operations/container.restart/run': (req) => (req.json.dry_run ? { body: { run: { status: 'dry_run' }, plan: 'p' } } : { body: { run: { status: 'succeeded' }, result: {} } }),
    },
  });
  button('Restart…').click();
  await settle();
  button('Confirm restart').click();
  await settle();
  assert.equal(sharedState.toast.message, 'The container was restarted.');
});
