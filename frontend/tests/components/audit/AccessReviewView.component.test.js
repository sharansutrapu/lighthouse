import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import AccessReviewView from '../../../src/features/audit/AccessReviewView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, setValue, signIn } from './_helpers.js';

let wrapper;
let api;
const restores = [];

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  while (restores.length) restores.pop()();
  resetState();
});

const report = () => ({
  docker_unavailable: false,
  users: [
    {
      user_id: 1,
      username: 'root',
      email: 'root@example.com',
      is_admin: true,
      is_active: true,
      effective_actions: { start: true, delete: true },
      effective_patterns: ['*'],
      resolved_container_count: 2,
      resolved_containers: [{ id: 'c1', node_id: '', name: 'web', state: 'running' }, { id: 'c2', node_id: 'edge-1', name: 'db', state: 'exited' }],
      pat_count: 2,
      pat_scopes: ['read', 'write'],
      last_login_at: new Date().toISOString(),
    },
    {
      user_id: 2,
      username: 'bob',
      email: 'bob@example.com',
      is_admin: false,
      is_active: false,
      team_name: 'Ops',
      effective_actions: { start: true, delete: false },
      effective_patterns: null,
      resolved_container_count: 0,
      resolved_containers: null,
      pat_count: 0,
      last_login_at: null,
    },
  ],
});
const snapshots = () => [
  { id: 3, created_at: new Date().toISOString(), trigger: 'weekly', user_count: 2 },
  { id: 2, created_at: new Date().toISOString(), trigger: 'manual', user_count: 2 },
];
const diff = (over = {}) => ({
  baseline_snapshot_id: 3,
  baseline_at: new Date().toISOString(),
  added_users: ['carol'],
  removed_users: [],
  changed_users: [{ user_id: 2, username: 'bob', gained_permissions: ['delete'], lost_permissions: ['exec'], gained_containers: ['web'], lost_containers: [], pat_count_delta: 2 }],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/admin/access-review': { body: report() },
    'GET /api/admin/access-review/snapshots': { body: snapshots() },
    'GET /api/admin/access-review/diff': { body: diff() },
    ...over,
  };
}

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(AccessReviewView, { path: '/admin/access-review' });
  wrapper = mounted.wrapper;
  return mounted;
}

const userRows = () => $$(wrapper, 'tbody tr:not(.expanded-row)');
const row = (name) => userRows().find((r) => r.textContent.includes(name));

test('renders every user with role, team, effective actions, patterns, PATs and last login', async () => {
  api = mockApi(routes());
  await mountView();
  assert.equal(userRows().length, 2);
  const root = row('root');
  assert.match(root.textContent, /Admin/);
  assert.match(root.textContent, /✓ start/);
  assert.match(root.textContent, /✓ delete/);
  assert.equal($(root, 'code.pat-code').textContent, '*');
  assert.match(root.textContent, /2 active/);
  assert.match(root.textContent, /read, write/);
  assert.doesNotMatch(root.textContent, /Never/);
  const bob = row('bob');
  assert.match(bob.textContent, /Staff/);
  assert.match(bob.textContent, /Team: Ops/);
  assert.match(bob.textContent, /Inactive/);
  assert.match(bob.textContent, /✕ delete/);
  assert.match(bob.textContent, /Never/);
  assert.equal($$(bob, 'code.pat-code').length, 0, 'null patterns are tolerated');
});

test('shows a loading placeholder and disabled buttons while the report is being built', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/access-review': async () => { await gate.promise; return { body: report() }; } }));
  await mountView();
  assert.match(wrapper.text(), /Building access review/);
  assert.equal(buttonByText(wrapper, 'Loading').disabled, true);
  gate.release();
  await flush();
  assert.equal(userRows().length, 2);
  assert.equal(buttonByText(wrapper, 'Refresh').disabled, false);
});

test('an empty report says there are no users', async () => {
  api = mockApi(routes({ 'GET /api/admin/access-review': { body: { users: [] } } }));
  await mountView();
  assert.match(wrapper.text(), /No users found/);
});

test('report load errors (403, 500, network) show an alert with a working Try again', async () => {
  let fail = true;
  api = mockApi(routes({ 'GET /api/admin/access-review': () => (fail ? { status: 403, body: { error: 'Administrator access required' } } : { body: report() }) }));
  await mountView();
  const alert = $(wrapper, '[role="alert"]');
  assert.match(alert.textContent, /Administrator access required/);
  fail = false;
  buttonByText(alert, 'Try again').click();
  await flush();
  assert.equal($$(wrapper, '.error-box').length, 0);
  assert.equal(userRows().length, 2);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/access-review': { networkError: true } }));
  await mountView();
  assert.match($(wrapper, '.error-box').textContent, /server is unreachable/);
});

test('warns when the Docker daemon is unreachable', async () => {
  api = mockApi(routes({ 'GET /api/admin/access-review': { body: { ...report(), docker_unavailable: true } } }));
  await mountView();
  assert.match($(wrapper, '.info-banner').textContent, /Docker daemon is unreachable/);
});

test('"Show N container(s)" expands the resolved containers and toggles back', async () => {
  api = mockApi(routes());
  await mountView();
  const toggle = () => buttonByText(row('root'), 'container(s)');
  assert.match(toggle().textContent, /Show 2 container\(s\)/);
  assert.equal(toggle().getAttribute('aria-expanded'), 'false');
  toggle().click();
  await flush();
  assert.equal(toggle().getAttribute('aria-expanded'), 'true');
  const tags = $$(wrapper, '.container-tag').map((t) => t.textContent.replace(/\s+/g, ' ').trim());
  assert.deepEqual(tags, ['web (local · running)', 'db (edge-1 · exited)']);
  toggle().click();
  await flush();
  assert.equal($$(wrapper, '.container-tag').length, 0);

  buttonByText(row('bob'), 'container(s)').click();
  await flush();
  assert.match($(wrapper, '.expanded-row').textContent, /No matching containers/);
});

test('with snapshots the latest diff is loaded and summarised, listing every change', async () => {
  api = mockApi(routes());
  await mountView();
  assert.equal(api.callsTo('GET', '/api/admin/access-review/diff').length, 1);
  assert.equal(api.callsTo('GET', '/api/admin/access-review/diff')[0].query.since, undefined);
  const text = $(wrapper, '.diff-panel').textContent;
  assert.match(text, /Baseline #3/);
  assert.match(text, /Added users: 1/);
  assert.match(text, /Removed users: 0/);
  assert.match(text, /Changed users: 1/);
  assert.match(text, /Added:\s*carol/);
  assert.doesNotMatch(text, /Removed:/);
  assert.match(text, /\+perms: delete/);
  assert.match(text, /-perms: exec/);
  assert.match(text, /\+containers: web/);
  assert.match(text, /PATs: \+2/);
  assert.deepEqual($$(wrapper, '[aria-label="Baseline snapshot"] option').map((o) => o.value), ['', '3', '2']);
});

test('no drift is called out explicitly', async () => {
  api = mockApi(routes({ 'GET /api/admin/access-review/diff': { body: diff({ added_users: [], changed_users: [] }) } }));
  await mountView();
  assert.match(wrapper.text(), /No permission or container visibility changes since baseline snapshot/);
});

test('without any snapshot the diff is not requested and a hint explains how to take one', async () => {
  api = mockApi(routes({ 'GET /api/admin/access-review/snapshots': { body: [] } }));
  await mountView();
  assert.equal(api.callsTo('GET', '/api/admin/access-review/diff').length, 0);
  assert.match(wrapper.text(), /No snapshot has been taken yet/);
});

test('Compare uses the chosen baseline and negative-paths the error from the server', async () => {
  let reply = { body: diff({ baseline_snapshot_id: 2 }) };
  api = mockApi(routes({ 'GET /api/admin/access-review/diff': () => reply }));
  await mountView();
  setValue($(wrapper, '[aria-label="Baseline snapshot"]'), '2');
  await flush();
  buttonByText(wrapper, 'Compare').click();
  await flush();
  const calls = api.callsTo('GET', '/api/admin/access-review/diff');
  assert.equal(calls[1].query.since, '2');
  assert.match(wrapper.text(), /Baseline #2/);

  reply = { status: 404, body: { error: 'Snapshot not found' } };
  buttonByText(wrapper, 'Compare').click();
  await flush();
  assert.equal($(wrapper, '.diff-panel [role="alert"]').textContent.trim(), 'Snapshot not found');
  assert.doesNotMatch($(wrapper, '.diff-panel').textContent, /Baseline #/);
});

test('an older diff answer never replaces a newer one', async () => {
  const slow = deferred();
  let n = 0;
  api = mockApi(routes({
    'POST /api/admin/access-review/snapshots': { status: 201, body: { id: 4 } },
    'GET /api/admin/access-review/diff': async () => {
      n += 1;
      if (n === 2) {
        await slow.promise;
        return { body: diff({ baseline_snapshot_id: 99 }) };
      }
      return { body: diff({ baseline_snapshot_id: n === 1 ? 3 : 4 }) };
    },
  }));
  await mountView();
  buttonByText(wrapper, 'Compare').click();
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Comparing').disabled, true);
  buttonByText(wrapper, 'Capture Snapshot').click();
  await flush();
  assert.match(wrapper.text(), /Baseline #4/, 'the newer comparison (after the capture) is shown');
  slow.release();
  await flush();
  assert.match(wrapper.text(), /Baseline #4/);
  assert.doesNotMatch(wrapper.text(), /Baseline #99/);
});

test('Capture Snapshot posts, toasts, refreshes the snapshot list and the diff; it cannot be double-clicked', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/admin/access-review/snapshots': async () => { await gate.promise; return { status: 201, body: { id: 4 } }; } }));
  await mountView();
  buttonByText(wrapper, 'Capture Snapshot').click();
  await flush(1);
  const busy = buttonByText(wrapper, 'Saving');
  assert.equal(busy.disabled, true);
  busy.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/access-review/snapshots').length, 1);
  assert.equal(sharedState.toast.title, 'Snapshot saved');
  assert.equal(api.callsTo('GET', '/api/admin/access-review/snapshots').length, 2);
  assert.equal(api.callsTo('GET', '/api/admin/access-review/diff').length, 2);
});

test('a failed capture shows an error toast and refreshes nothing', async () => {
  api = mockApi(routes({ 'POST /api/admin/access-review/snapshots': { status: 500, body: { error: 'disk full' } } }));
  await mountView();
  buttonByText(wrapper, 'Capture Snapshot').click();
  await flush();
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'disk full');
  assert.equal(api.callsTo('GET', '/api/admin/access-review/snapshots').length, 1);
  assert.equal(buttonByText(wrapper, 'Capture Snapshot').disabled, false);
});

function fakeDownloads() {
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  const originalClick = HTMLAnchorElement.prototype.click;
  const state = { blobs: [], clicks: [] };
  URL.createObjectURL = (blob) => { state.blobs.push(blob); return 'blob:fake'; };
  URL.revokeObjectURL = () => {};
  HTMLAnchorElement.prototype.click = function click() { state.clicks.push(this.download); };
  restores.push(() => {
    URL.createObjectURL = originalCreate;
    URL.revokeObjectURL = originalRevoke;
    HTMLAnchorElement.prototype.click = originalClick;
  });
  return state;
}

test('Export CSV downloads the file with a fixed name and reports success', async () => {
  const downloads = fakeDownloads();
  api = mockApi(routes({ 'GET /api/admin/access-review/export': { text: 'user,role\nroot,admin\n' } }));
  await mountView();
  buttonByText(wrapper, 'Export CSV').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/access-review/export')[0].query.format, 'csv');
  assert.deepEqual(downloads.clicks, ['lighthouse-access-review.csv']);
  assert.equal(await downloads.blobs[0].text(), 'user,role\nroot,admin\n');
  assert.equal(sharedState.toast.title, 'Exported');
  assert.equal(buttonByText(wrapper, 'Export CSV').disabled, false);
});

test('export failures (403, network) show an error toast and download nothing', async () => {
  const downloads = fakeDownloads();
  api = mockApi(routes({ 'GET /api/admin/access-review/export': { status: 403, body: { error: 'Export is not permitted' } } }));
  await mountView();
  buttonByText(wrapper, 'Export CSV').click();
  await flush();
  assert.equal(sharedState.toast.message, 'Export is not permitted');
  assert.equal(downloads.clicks.length, 0);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/access-review/export': { networkError: true } }));
  await mountView();
  buttonByText(wrapper, 'Export CSV').click();
  await flush();
  assert.match(sharedState.toast.message, /server is unreachable/);
  assert.equal(downloads.clicks.length, 0);
  assert.equal(buttonByText(wrapper, 'Export CSV').disabled, false);
});

test('Refresh reloads the report, the snapshots and the diff', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/access-review').length, 2);
  assert.equal(api.callsTo('GET', '/api/admin/access-review/snapshots').length, 2);
  assert.equal(api.callsTo('GET', '/api/admin/access-review/diff').length, 2);
});
