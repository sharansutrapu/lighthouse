import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { reactive } from 'vue';
import StackHistory from '../../../src/features/safety/StackHistory.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const EDIT_ONLY = { id: 4, username: 'ed', is_admin: false, can_edit_deployments: true };
const revisions = [
  { revision: 3, source: 'deploy', actor_name: 'alice', created_at: new Date().toISOString(), current: true },
  { revision: 2, source: 'save', actor_name: '', created_at: new Date().toISOString(), deployed: true },
];
const detailOf = (n, extra = {}) => ({
  revision: n,
  source: 'save',
  created_at: new Date().toISOString(),
  current: n === 3,
  against: 'previous',
  against_revision: n - 1,
  compose_diff: { added: 1, removed: 0, hunks: [{ old_start: 1, old_lines: 0, new_start: 1, new_lines: 1, lines: [{ op: 'add', new: 1, text: 'image: b' }] }] },
  env_diff: { added: 1, removed: 0, hunks: [{ old_start: 1, old_lines: 0, new_start: 1, new_lines: 1, lines: [{ op: 'add', new: 1, text: 'A=1' }] }] },
  ...extra,
});
function routes(extra = {}) {
  return {
    'GET /api/stacks/7/revisions': { body: { revisions } },
    'GET /api/stacks/7/revisions/:n': (req) => ({ body: detailOf(Number(req.path.split('/').pop())) }),
    ...extra,
  };
}
const mountHistory = (stack = reactive({ id: 7, name: 'shop', status: 'stopped', compose_content: 'old', env_content: 'o' })) =>
  ({ stack, wrapper: h.mount(StackHistory, { props: { stack } }) });

test('a null revisions answer shows the empty history', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/stacks/7/revisions': { text: 'null' } }));
  mountHistory();
  await flush();
  assert.match(bodyText(), /No revisions yet/);
});

test('a revision without an actor is credited to the system; deployed and deploy times are shown', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/stacks/7/revisions/:n': (req) => ({ body: detailOf(Number(req.path.split('/').pop()), { actor_name: '', deployed_at: new Date().toISOString() }) }),
  }));
  mountHistory();
  await flush();
  const text = bodyText();
  assert.match(text, /by system/);
  assert.match(text, /deployed just now/);
  assert.match(qa('.sf-rev')[1].textContent, /deployed/);
});

test('the comparison base and the file tab can be switched back and forth', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await click(qa('.sf-seg-btn')[1]);
  assert.equal(api.calls.at(-1).query.against, 'current');
  await click(qa('.sf-seg-btn')[0]);
  assert.equal(api.calls.at(-1).query.against, 'previous');
  await click(buttonByText('.env'));
  assert.match(bodyText(), /A=1/);
  await click(buttonByText('docker-compose.yml'));
  assert.match(bodyText(), /image: b/);
});

test('an editor without deploy rights is not offered "Deploy after restoring"', async () => {
  signIn(EDIT_ONLY);
  h.mockApi(routes());
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  assert.ok(buttonByText(/Restore this revision/));
  assert.doesNotMatch(bodyText(), /Deploy after restoring/);
});

test('a restore that never reaches the server shows an error and keeps the editor content', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/stacks/7/revisions/2/rollback': { networkError: true } }));
  const { stack } = mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await click(buttonByText(/Restore this revision/));
  await click(buttonByText('Confirm restore'));
  assert.match(q('.sf-outcome-bad').textContent, /unreachable/);
  assert.equal(stack.compose_content, 'old');
  assert.equal(api.callsTo('POST', '/api/stacks/7/revisions/2/rollback').length, 1);
});
