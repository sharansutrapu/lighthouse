import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import AgentsAdminView from '../../../src/features/agentops/AgentsAdminView.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const TOOLS = '/api/admin/agents/tools';
const ACTIVITY = '/api/admin/agents/activity';

const toolsBody = () => ({
  tools: [
    { name: 'stop_container', scope: 'mcp:write', destructive: true },
    { name: 'list_containers', scope: 'mcp:read' },
    { name: 'get_logs', scope: 'mcp:read' },
    { name: 'purge_bin', scope: 'mcp:admin', destructive: true },
    { name: 'odd_tool', scope: 'mcp:custom' },
  ],
});
const activityBody = (extra = {}) => ({
  max_calls_per_min: 30,
  max_destructive_per_min: 5,
  activity: [
    { id: 1, tool_name: 'list_containers', username: 'agent-a', scope: 'mcp:read', decision: 'allowed', detail: 'ok', created_at: new Date().toISOString() },
    { id: 2, tool_name: 'stop_container', username: 'agent-b', scope: 'mcp:write', decision: 'rate_limited', detail: 'budget exceeded', created_at: new Date().toISOString() },
    { id: 3, tool_name: 'purge_bin', username: 'agent-c', scope: 'mcp:admin', decision: 'scope_denied', detail: '', created_at: new Date().toISOString() },
  ],
  ...extra,
});
const routes = (over = {}) => ({ [`GET ${TOOLS}`]: { body: toolsBody() }, [`GET ${ACTIVITY}`]: { body: activityBody() }, ...over });

async function mountView() {
  const w = h.mount(AgentsAdminView);
  await flush();
  return w;
}

test('requests both admin endpoints with the session token and renders tools by scope', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  assert.deepEqual(api.calls.map((c) => `${c.method} ${c.path}`).sort(), [`GET ${ACTIVITY}`, `GET ${TOOLS}`]);
  assert.match(api.calls[0].headers.authorization, /^Bearer /);
  const cards = qa('.lh-grid-3 .lh-card');
  assert.equal(cards.length, 4, 'three standard scopes plus the unknown one');
  const text = (i) => cards[i].textContent.replace(/\s+/g, ' ');
  assert.match(text(0), /mcp:read.*get_logs.*list_containers/, 'tools are sorted by name');
  assert.match(text(1), /mcp:write.*stop_container.*destructive/);
  assert.match(text(2), /mcp:admin.*purge_bin.*destructive/);
  assert.match(text(3), /mcp:custom.*odd_tool/);
  assert.doesNotMatch(text(0), /destructive/);
});

test('shows the per-agent budget and the activity trail with decision badges', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  assert.match(bodyText(), /Budget per agent: 30 calls\/min, 5 destructive calls\/min\./);
  const rows = qa('.lh-row', qa('.lh-card').at(-1));
  assert.equal(rows.length, 3);
  assert.match(rows[0].textContent, /by agent-a \(mcp:read\)/);
  assert.ok(rows[0].querySelector('.lh-badge-ok'));
  assert.ok(rows[1].querySelector('.lh-badge-warn'));
  assert.match(rows[1].textContent, /rate limited/);
  assert.match(rows[1].textContent, /budget exceeded/);
  assert.ok(rows[2].querySelector('.lh-badge-danger'));
  assert.match(rows[2].textContent, /scope denied/);
  assert.doesNotMatch(rows[0].textContent, /\bok\b.*\bok\b/, 'the "ok" detail is not repeated as text');
});

test('empty tools and activity', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${TOOLS}`]: { body: { tools: [] } }, [`GET ${ACTIVITY}`]: { body: { activity: [] } } }));
  await mountView();
  assert.equal(qa('.lh-grid-3 .lh-card').length, 3);
  assert.equal(qa('.lh-grid-3 .lh-card').every((c) => /No tools in this scope\./.test(c.textContent)), true);
  assert.match(bodyText(), /No MCP tool invocations recorded yet\./);
  assert.doesNotMatch(bodyText(), /Budget per agent/);
});

test('shows a loading status and disables Refresh while loading', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ [`GET ${TOOLS}`]: async () => { await g.wait(); return { body: toolsBody() }; } }));
  h.mount(AgentsAdminView);
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading/);
  assert.equal(buttonByText(/Refreshing/).disabled, true);
  await g.open();
  assert.equal(q('[role="status"]'), null);
  assert.equal(buttonByText('Refresh').disabled, false);
});

test('errors: 403 for non-admins, 500, one of two endpoints failing, and offline', async () => {
  signIn({ id: 2, username: 'user', is_admin: false });
  h.mockApi(routes({ [`GET ${TOOLS}`]: { status: 403, body: { error: 'Administrator access required' } } }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /Administrator access required/);
  assert.equal(qa('.lh-grid-3').length, 0, 'no data is shown after a failure');
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${ACTIVITY}`]: { status: 500, body: { error: 'audit store down' } } }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /audit store down/);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${TOOLS}`]: { networkError: true } }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${TOOLS}`]: { status: 502, text: '' } }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /HTTP 502/);
});

test('Refresh reloads and recovers from an error', async () => {
  signIn(ADMIN);
  let fail = true;
  const api = h.mockApi(routes({ [`GET ${ACTIVITY}`]: () => (fail ? { status: 500, body: { error: 'boom' } } : { body: activityBody() }) }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /boom/);
  fail = false;
  await click(buttonByText('Refresh'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /Recent MCP Invocations/);
  assert.equal(api.callsTo('GET', TOOLS).length, 2);
});

test('unmounting while a request is in flight does not throw or request again', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ [`GET ${TOOLS}`]: async () => { await g.wait(); return { body: toolsBody() }; } }));
  const w = h.mount(AgentsAdminView);
  await flush();
  w.unmount();
  await g.open();
  assert.equal(api.calls.length, 2);
});
