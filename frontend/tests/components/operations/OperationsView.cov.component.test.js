import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, q, qa, buttonByText, click, setChecked, flush, registerRegistryShim } from '../_shared/_helpers.js';

registerRegistryShim();
const { default: OperationsView } = await import('../../../src/features/operations/OperationsView.vue');

const h = harness();
afterEach(() => h.done());

const OPS = '/api/operations';
const op = (over = {}) => ({ id: 'x.op', title: 'Do X', category: 'misc', risk: 'low', description: 'Does X.', can_run: true, params: [], ...over });
const routes = (ops, over = {}) => ({ [`GET ${OPS}`]: { body: ops }, [`GET ${OPS}/runs`]: { body: [] }, ...over });

async function mountOps() {
  h.mount(ConfirmDialog);
  const w = h.mount(OperationsView);
  await flush(6);
  return w;
}
const card = (id) => qa('.ops-card').find((c) => c.querySelector('.ops-id').textContent === id);
const runBtn = (id) => buttonByText('Run', card(id));

test('null catalog and history answers show an empty catalog without errors', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${OPS}`]: { text: 'null' }, [`GET ${OPS}/runs`]: { text: 'null' } });
  await mountOps();
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('.ops-card').length, 0);
});

test('operations without a params list are runnable and the history row tolerates a missing status', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes([op({ params: undefined })], {
    [`GET ${OPS}/runs`]: { body: [{ id: 1, op_id: 'x.op', resource: 'r', actor_name: 'a', actor_kind: 'user', started_at: new Date().toISOString(), duration_ms: 5 }] },
    [`POST ${OPS}/x.op/run`]: { body: { run: { status: 'succeeded' }, result: {} } },
  }));
  await mountOps();
  await click(runBtn('x.op'));
  assert.equal(api.callsTo('POST', `${OPS}/x.op/run`).length, 1);
  assert.equal(sharedState.toast.message, 'Do X');
});

test('a missing required parameter without a label is named by its key', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes([op({ params: [{ name: 'target', required: true, type: 'string' }] })]));
  await mountOps();
  await click(runBtn('x.op'));
  assert.match(card('x.op').textContent, /Fill in: target\./);
  assert.equal(api.callsTo('POST', `${OPS}/x.op/run`).length, 0);
});

test('a checkbox parameter is sent as true when ticked, left out when cleared, and labelled "Enabled" without help', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes([op({ params: [{ name: 'flag', type: 'bool' }] })], { [`POST ${OPS}/x.op/run`]: { body: { run: { status: 'succeeded', message: 'ok' } } } }));
  await mountOps();
  assert.match(card('x.op').textContent, /Enabled/);
  const box = card('x.op').querySelector('input[type="checkbox"]');
  await setChecked(box, true);
  await click(runBtn('x.op'));
  assert.deepEqual(api.callsTo('POST', `${OPS}/x.op/run`)[0].json.params, { flag: 'true' });
  await setChecked(box, false);
  await click(runBtn('x.op'));
  assert.deepEqual(api.callsTo('POST', `${OPS}/x.op/run`)[1].json.params, {});
});

test('outcomes: the run message, the result message, or nothing are shown; a block that is not overridable offers no override', async () => {
  signIn(ADMIN);
  let reply;
  h.mockApi(routes([op()], { [`POST ${OPS}/x.op/run`]: () => ({ body: reply }) }));
  await mountOps();

  reply = { run: { status: 'failed', message: 'It broke' } };
  await click(runBtn('x.op'));
  assert.match(card('x.op').querySelector('.ops-result').textContent, /It broke/);

  reply = { run: { status: 'failed' }, result: { message: 'Result says no' }, findings: [{ severity: 'block', message: 'Blocked, not overridable' }] };
  await click(runBtn('x.op'));
  assert.match(card('x.op').querySelector('.ops-result').textContent, /Result says no/);
  assert.match(card('x.op').querySelector('.ops-result').textContent, /Blocked, not overridable/);

  reply = { run: { status: 'blocked' } };
  await click(runBtn('x.op'));
  assert.equal(buttonByText(/Override/, card('x.op')), undefined);
  assert.equal(card('x.op').querySelector('.ops-findings'), null);
});

test('a successful run uses the result message in the toast', async () => {
  signIn(ADMIN);
  h.mockApi(routes([op()], { [`POST ${OPS}/x.op/run`]: { body: { run: { status: 'succeeded' }, result: { message: 'All done' } } } }));
  await mountOps();
  await click(runBtn('x.op'));
  assert.equal(sharedState.toast.message, 'All done');
});

test('a null history answer after a run keeps the page working', async () => {
  signIn(ADMIN);
  let historyCalls = 0;
  h.mockApi(routes([op()], {
    [`GET ${OPS}/runs`]: () => { historyCalls += 1; return historyCalls === 1 ? { body: [] } : { text: 'null' }; },
    [`POST ${OPS}/x.op/run`]: { body: { run: { status: 'succeeded', message: 'ok' } } },
  }));
  await mountOps();
  await click(runBtn('x.op'));
  assert.equal(historyCalls, 2);
  assert.equal(q('[role="alert"]'), null);
});

test('a network failure shows a readable failure and keeps the card usable', async () => {
  signIn(ADMIN);
  h.mockApi(routes([op()], { [`POST ${OPS}/x.op/run`]: { networkError: true } }));
  await mountOps();
  await click(runBtn('x.op'));
  assert.match(card('x.op').textContent, /unreachable/);
  assert.equal(runBtn('x.op').disabled, false);
});
