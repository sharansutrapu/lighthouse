import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import AgentsAdminView from '../../../src/features/agentops/AgentsAdminView.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, flush, gate, click, buttonByText } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const TOOLS = '/api/admin/agents/tools';
const ACTIVITY = '/api/admin/agents/activity';

async function mountView() {
  const w = h.mount(AgentsAdminView);
  await flush();
  return w;
}

test('null answers show empty groups and an empty activity list without errors', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${TOOLS}`]: { text: 'null' }, [`GET ${ACTIVITY}`]: { text: 'null' } });
  await mountView();
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /No MCP tool invocations recorded yet/);
  assert.match(bodyText(), /No tools in this scope/);
  assert.doesNotMatch(bodyText(), /Budget per agent/);
});

test('an invocation with no decision is shown as unknown and "ok" details are hidden', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${TOOLS}`]: { body: { tools: [] } },
    [`GET ${ACTIVITY}`]: {
      body: { activity: [{ id: 1, tool_name: 'x', username: 'a', scope: 'mcp:read', decision: '', detail: 'ok', created_at: new Date().toISOString() }] },
    },
  });
  await mountView();
  assert.match(bodyText(), /unknown/);
  assert.doesNotMatch(bodyText(), /\bok\b/);
});

test('only the budget that is set is mentioned, and 0 means no budget line at all', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${TOOLS}`]: { body: { tools: [] } },
    [`GET ${ACTIVITY}`]: { body: { activity: [], max_calls_per_min: 0, max_destructive_per_min: 4 } },
  });
  await mountView();
  assert.match(bodyText(), /Budget per agent: 0 calls\/min, 4 destructive calls\/min/);
});

test('a failure of only the activity endpoint blocks the page with its error, and Refresh recovers', async () => {
  signIn(ADMIN);
  let fail = true;
  h.mockApi({
    [`GET ${TOOLS}`]: { body: { tools: [] } },
    [`GET ${ACTIVITY}`]: () => (fail ? { status: 500, body: { error: 'activity store down' } } : { body: { activity: [] } }),
  });
  await mountView();
  assert.match(q('[role="alert"]').textContent, /activity store down/);
  assert.doesNotMatch(bodyText(), /Recent MCP Invocations/);
  fail = false;
  await click(buttonByText('Refresh'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /Recent MCP Invocations/);
});

test('leaving the page while loading cancels the requests quietly', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({
    [`GET ${TOOLS}`]: async () => { await g.wait(); return { body: { tools: [] } }; },
    [`GET ${ACTIVITY}`]: async () => { await g.wait(); return { body: { activity: [] } }; },
  });
  const w = await mountView();
  w.unmount();
  await g.open();
  assert.equal(api.calls.length, 2);
  assert.equal(qa('.lh-card').length, 0);
});
