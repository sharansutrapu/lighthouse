import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import AccessReviewView from '../../../src/features/audit/AccessReviewView.vue';
import { $, $$, buttonByText, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const user = (over = {}) => ({
  user_id: 1,
  username: 'root',
  email: 'r@example.com',
  is_admin: true,
  is_active: true,
  effective_actions: { start: true },
  effective_patterns: ['*'],
  resolved_container_count: 0,
  resolved_containers: [],
  pat_count: 0,
  last_login_at: null,
  ...over,
});
const snapshots = () => [{ id: 3, created_at: new Date().toISOString(), trigger: 'weekly', user_count: 1 }];

function routes(over = {}) {
  return {
    'GET /api/admin/access-review': { body: { users: [user()] } },
    'GET /api/admin/access-review/snapshots': { body: snapshots() },
    'GET /api/admin/access-review/diff': { body: { baseline_snapshot_id: 3, baseline_at: new Date().toISOString() } },
    ...over,
  };
}

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(AccessReviewView, { path: '/' });
  wrapper = mounted.wrapper;
}

test('a null report and null snapshot list render an empty matrix without errors', async () => {
  api = mockApi(routes({ 'GET /api/admin/access-review': { text: 'null' }, 'GET /api/admin/access-review/snapshots': { text: 'null' } }));
  await mountView();
  assert.match(wrapper.text(), /No users found/);
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.equal(api.callsTo('GET', '/api/admin/access-review/diff').length, 0);
});

test('unparseable or missing dates show a dash instead of "Invalid Date"', async () => {
  api = mockApi(routes({
    'GET /api/admin/access-review': { body: { users: [user({ last_login_at: 'garbage' })] } },
    'GET /api/admin/access-review/diff': { body: { baseline_snapshot_id: 3, baseline_at: null, added_users: ['x'] } },
  }));
  await mountView();
  assert.doesNotMatch(wrapper.text(), /Invalid Date/);
  assert.match($(wrapper, 'tbody').textContent, /—/);
  assert.match($(wrapper, '.diff-pill').textContent, /Baseline #3 \(—\)/);
});

test('a drift made only of removals and losses lists exactly those, with a negative PAT change unsigned', async () => {
  api = mockApi(routes({
    'GET /api/admin/access-review/diff': {
      body: {
        baseline_snapshot_id: 3,
        baseline_at: new Date().toISOString(),
        removed_users: ['dave'],
        changed_users: [{ user_id: 2, username: 'bob', lost_permissions: ['exec'], lost_containers: ['db'], pat_count_delta: -1 }, { user_id: 3, username: 'cy', gained_permissions: ['x'], pat_count_delta: 0 }],
      },
    },
  }));
  await mountView();
  const text = $(wrapper, '.diff-lists').textContent.replace(/\s+/g, ' ');
  assert.match(text, /Removed: dave/);
  assert.doesNotMatch(text, /Added:/);
  assert.match(text, /-perms: exec/);
  assert.match(text, /-containers: db/);
  assert.match(text, /PATs: -1/);
});

test('a user whose only change is gained access shows just the gains and a positive PAT change', async () => {
  api = mockApi(routes({
    'GET /api/admin/access-review/diff': {
      body: {
        baseline_snapshot_id: 3,
        baseline_at: new Date().toISOString(),
        changed_users: [{ user_id: 2, username: 'bob', gained_permissions: ['delete'], gained_containers: ['web'], pat_count_delta: 3 }],
      },
    },
  }));
  await mountView();
  const card = $(wrapper, '.diff-user-card').textContent.replace(/\s+/g, ' ');
  assert.match(card, /\+perms: delete/);
  assert.match(card, /\+containers: web/);
  assert.match(card, /PATs: \+3/);
  assert.doesNotMatch(card, /-perms|-containers/);
});

test('a refresh while the first comparison is in flight makes the older answer irrelevant', async () => {
  let calls = 0;
  let release;
  const first = new Promise((resolve) => { release = resolve; });
  api = mockApi(routes({
    'GET /api/admin/access-review/diff': async () => {
      calls += 1;
      if (calls === 1) {
        await first;
        return { body: { baseline_snapshot_id: 1, baseline_at: new Date().toISOString(), added_users: ['stale'] } };
      }
      return { body: { baseline_snapshot_id: 2, baseline_at: new Date().toISOString(), added_users: ['fresh'] } };
    },
  }));
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.match(wrapper.text(), /fresh/);
  release();
  await flush();
  assert.match(wrapper.text(), /fresh/);
  assert.doesNotMatch(wrapper.text(), /stale/);
  assert.equal($$(wrapper, '.diff-pill')[0].textContent.includes('#2'), true);
});
