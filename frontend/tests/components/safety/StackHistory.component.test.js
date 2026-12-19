import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { reactive } from 'vue';
import StackHistory from '../../../src/features/safety/StackHistory.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, EDITOR, VIEWER, bodyText, q, qa, buttonByText, click, setValue, setChecked, flush, gate } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const revisions = [
  { revision: 3, source: 'deploy', actor_name: 'alice', created_at: new Date().toISOString(), running: true, current: true, note: 'ship it' },
  { revision: 2, source: 'save', actor_name: '', created_at: new Date().toISOString() },
  { revision: 1, source: 'create', actor_name: 'bob', created_at: new Date().toISOString() },
];
const detailOf = (n, extra = {}) => ({
  revision: n,
  source: 'save',
  actor_name: 'bob',
  created_at: new Date().toISOString(),
  current: n === 3,
  against: n === 1 ? 'none' : 'previous',
  against_revision: n - 1,
  compose_diff: { added: 1, removed: 1, hunks: [{ old_start: 1, old_lines: 1, new_start: 1, new_lines: 1, lines: [{ op: 'del', old: 1, text: 'image: a' }, { op: 'add', new: 1, text: 'image: b' }] }] },
  env_diff: { identical: true },
  ...extra,
});

function routes(extra = {}) {
  return {
    'GET /api/stacks/7/revisions': { body: { revisions } },
    'GET /api/stacks/7/revisions/:n': (req) => ({ body: detailOf(Number(req.path.split('/').pop())) }),
    ...extra,
  };
}
const mountHistory = (stack = reactive({ id: 7, name: 'shop', status: 'running', compose_content: 'old', env_content: 'o' })) =>
  ({ stack, wrapper: h.mount(StackHistory, { props: { stack } }) });

test('loads revisions, selects the newest and shows its diff', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  mountHistory();
  await flush();
  assert.deepEqual(api.calls.map((c) => `${c.method} ${c.path}`), ['GET /api/stacks/7/revisions', 'GET /api/stacks/7/revisions/3']);
  assert.equal(api.calls[1].query.against, 'previous');
  const text = bodyText();
  assert.match(text, /3 revisions/);
  assert.match(text, /#3/);
  assert.match(text, /running/, 'the running revision is badged while the stack is up');
  assert.match(text, /newest/);
  assert.match(text, /ship it/);
  assert.match(text, /Deployed by alice/);
  assert.match(text, /Saved by system/);
  assert.match(text, /@@ -1,1 \+1,1 @@/);
  assert.match(text, /image: a/);
  assert.match(text, /\+1 -1 lines/);
  assert.match(text, /compared with revision #2/);
  assert.match(text, /nothing to restore/, 'the newest revision cannot be restored');
  assert.equal(buttonByText(/Restore this revision/), undefined);
});

test('empty history, load error with retry, and a missing stack id', async () => {
  signIn(ADMIN);
  let mode = 'empty';
  const api = h.mockApi({
    'GET /api/stacks/7/revisions': () => (mode === 'empty' ? { body: { revisions: [] } } : mode === 'err' ? { status: 500, body: { error: 'db down' } } : mode === 'down' ? { networkError: true } : { body: { revisions } }),
    'GET /api/stacks/7/revisions/:n': (req) => ({ body: detailOf(Number(req.path.split('/').pop())) }),
  });
  mountHistory();
  await flush();
  assert.match(bodyText(), /No revisions yet/);
  mode = 'err';
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /db down/);
  mode = 'down';
  await click(buttonByText('Try again'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Try again'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /3 revisions/);

  const before = api.calls.length;
  h.mount(StackHistory, { props: { stack: { name: 'unsaved' } } });
  await flush();
  assert.equal(api.calls.length, before, 'no stack id means no request');
});

test('selecting another revision loads it; compare toggle re-requests with against=current', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[2]);
  assert.equal(api.calls.at(-1).path, '/api/stacks/7/revisions/1');
  assert.match(bodyText(), /the first revision has nothing before it/);
  assert.equal(qa('.sf-rev')[2].getAttribute('aria-current'), 'true');

  await click(buttonByText('Compared with stored now'));
  assert.equal(api.calls.at(-1).query.against, 'current');
  assert.match(bodyText(), /what restoring the revision would change right now/);
  const n = api.calls.length;
  await click(buttonByText('Compared with stored now'));
  assert.equal(api.calls.length, n, 'choosing the active mode again does nothing');
});

test('a revision that fails to load shows its error', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/stacks/7/revisions/:n': { status: 404, body: { error: 'revision gone' } } }));
  mountHistory();
  await flush();
  assert.match(q('[role="alert"]').textContent, /revision gone/);
});

test('hidden env content hides the .env tab', async () => {
  signIn(VIEWER);
  h.mockApi(routes({ 'GET /api/stacks/7/revisions/:n': (req) => ({ body: detailOf(Number(req.path.split('/').pop()), { env_hidden: true }) }) }));
  mountHistory();
  await flush();
  assert.equal(buttonByText('.env'), undefined);
  assert.match(bodyText(), /visible to editors and administrators only/);
});

test('tabs switch between compose and env diffs', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  mountHistory();
  await flush();
  await click(buttonByText('.env'));
  assert.match(bodyText(), /No differences/);
  assert.equal(q('.sf-diff'), null);
});

test('viewers cannot restore; editors can restore only after confirming; cancel sends nothing', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  assert.equal(buttonByText(/Restore this revision/), undefined);
  await h.done();

  signIn(EDITOR);
  const api = h.mockApi(routes());
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await click(buttonByText(/Restore this revision/));
  assert.match(q('.sf-confirm').textContent, /replaces the stack definition/);
  assert.match(q('.sf-confirm').textContent, /Unsaved edits in the editor are lost/);
  await click(buttonByText('Cancel'));
  assert.equal(api.callsTo('POST', '/api/stacks/7/revisions/2/rollback').length, 0);
  assert.ok(buttonByText(/Restore this revision/), 'back to the unconfirmed state');
});

test('confirmed restore posts note and deploy flag, updates the stack and toasts', async () => {
  signIn({ ...EDITOR, can_create_deployments: true });
  const api = h.mockApi(routes({
    'POST /api/stacks/7/revisions/2/rollback': {
      body: { revision: { revision: 4 }, stack: { compose_content: 'restored', env_content: 'E=1', status: 'stopped', updated_at: 'now' }, deploy: { run: { status: 'succeeded' } } },
    },
  }));
  const { stack } = mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await setValue(q('input.sf-input'), '  roll back  ');
  await setChecked(qa('input[type="checkbox"]')[0], true);
  await click(buttonByText(/Restore this revision/));
  assert.match(q('.sf-confirm').textContent, /The stack is then deployed/);
  await click(buttonByText('Confirm restore'));

  const [post] = api.callsTo('POST', '/api/stacks/7/revisions/2/rollback');
  assert.deepEqual(post.json, { deploy: true, note: 'roll back' });
  assert.equal(stack.compose_content, 'restored');
  assert.equal(stack.env_content, 'E=1');
  assert.equal(stack.status, 'stopped');
  assert.match(q('.sf-outcome-ok').textContent, /Restored as revision #4\. Deployed\./);
  assert.equal(sharedState.toast.title, 'Stack restored');
  assert.equal(sharedState.toast.type, 'success');
});

test('a failed restore (4xx without a revision) shows the server error and no toast', async () => {
  signIn(EDITOR);
  const api = h.mockApi(routes({ 'POST /api/stacks/7/revisions/2/rollback': { status: 409, body: { error: 'stack is busy' } } }));
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await click(buttonByText(/Restore this revision/));
  await click(buttonByText('Confirm restore'));
  assert.match(q('.sf-outcome-bad').textContent, /stack is busy/);
  assert.equal(sharedState.toast.visible, false);
  assert.deepEqual(api.callsTo('POST', '/api/stacks/7/revisions/2/rollback')[0].json, { deploy: false, note: '' });
});

test('a restore whose deploy failed shows the explanation', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'POST /api/stacks/7/revisions/2/rollback': {
      status: 422,
      body: { revision: { revision: 4 }, deploy: { run: { status: 'blocked', message: 'port taken' }, explanation: { title: 'Port clash', cause: 'c', fix: 'f', severity: 'block' } } },
    },
  }));
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await setChecked(qa('input[type="checkbox"]')[0], true);
  await click(buttonByText(/Restore this revision/));
  await click(buttonByText('Confirm restore'));
  assert.match(q('.sf-outcome-bad').textContent, /The deploy was blocked: port taken/);
  assert.match(bodyText(), /Port clash/);
  assert.equal(sharedState.toast.visible, false);
});

test('the confirm button is disabled while restoring so it cannot be double submitted', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ 'POST /api/stacks/7/revisions/2/rollback': async () => { await g.wait(); return { body: { revision: { revision: 4 } } }; } }));
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await click(buttonByText(/Restore this revision/));
  await click(buttonByText('Confirm restore'));
  const busy = buttonByText(/Restoring/);
  assert.equal(busy.disabled, true);
  await click(busy);
  await g.open();
  assert.equal(api.callsTo('POST', '/api/stacks/7/revisions/2/rollback').length, 1);
});

test('a slow detail answer for a previous selection never overwrites the latest one', async () => {
  signIn(ADMIN);
  const slow = gate();
  h.mockApi(routes({
    'GET /api/stacks/7/revisions/:n': async (req) => {
      const n = Number(req.path.split('/').pop());
      if (n === 2) await slow.wait();
      return { body: detailOf(n) };
    },
  }));
  mountHistory();
  await flush();
  await click(qa('.sf-rev')[1]);
  await click(qa('.sf-rev')[2]);
  await slow.open();
  assert.match(q('.sf-detail-head h4').textContent, /Revision #1/);
});

test('a different stack resets the selection and reloads', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/stacks/8/revisions': { body: { revisions: [{ revision: 9, source: 'create', current: true }] } },
    'GET /api/stacks/8/revisions/9': { body: detailOf(9) },
  }));
  const { wrapper } = mountHistory();
  await flush();
  await wrapper.setProps({ stack: { id: 8, name: 'other', status: 'stopped' } });
  await flush();
  assert.ok(api.callsTo('GET', '/api/stacks/8/revisions').length === 1);
  assert.match(q('.sf-detail-head h4').textContent, /Revision #9/);
  assert.match(bodyText(), /\b1 revision(?!s)/);
});
