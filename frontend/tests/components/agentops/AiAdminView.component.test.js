import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import AiAdminView from '../../../src/features/agentops/AiAdminView.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const CONFIG = '/api/admin/ai/config';
const HISTORY = '/api/admin/ai/history';
const cfg = (over = {}) => ({ enabled: true, model: 'gpt-x', retention_days: 30, base_url_set: true, api_key_set: false, ...over });
const historyBody = () => ({
  history: [
    { id: 1, assist: 'explain_error', target: 'web', username: 'alice', used_llm: true, summary: 'Port 80 was taken', created_at: new Date().toISOString() },
    { id: 2, assist: 'diagnose', target: '', username: 'bob', used_llm: false, summary: 'Container exited with code 1', created_at: new Date().toISOString() },
  ],
});
const routes = (over = {}) => ({ [`GET ${CONFIG}`]: { body: cfg() }, [`GET ${HISTORY}`]: { body: historyBody() }, ...over });
async function mountView() {
  const w = h.mount(AiAdminView);
  await flush();
  return w;
}

test('loads config and history and shows the LLM state, model, retention and credentials status', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  assert.deepEqual(api.calls.map((c) => c.path).sort(), [CONFIG, HISTORY]);
  const text = bodyText();
  assert.match(text, /LLM Enabled: Yes/);
  assert.match(text, /Model: gpt-x/);
  assert.match(text, /Retention: 30 days/);
  assert.match(text, /Endpoint: configured/);
  assert.match(text, /API key: missing/);
});

test('rule-first only: credential lines are hidden and the model falls back to "default"', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${CONFIG}`]: { body: cfg({ enabled: false, model: '' }) } }));
  await mountView();
  assert.match(bodyText(), /LLM Enabled: Rule-First Only/);
  assert.match(bodyText(), /Model: default/);
  assert.doesNotMatch(bodyText(), /Endpoint:/);
  assert.doesNotMatch(bodyText(), /API key:/);
});

test('missing endpoint and present key are reflected when enabled', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${CONFIG}`]: { body: cfg({ base_url_set: false, api_key_set: true }) } }));
  await mountView();
  assert.match(bodyText(), /Endpoint: missing/);
  assert.match(bodyText(), /API key: set/);
});

test('history rows show assist, target, user, LLM vs rule and the summary', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  const rows = qa('.lh-row', qa('.lh-card').at(-1));
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /explain_error · web/);
  assert.match(rows[0].textContent, /alice · LLM · just now/);
  assert.match(rows[0].textContent, /Port 80 was taken/);
  assert.match(rows[1].textContent, /diagnose/);
  assert.doesNotMatch(rows[1].textContent, /diagnose ·/, 'no dangling separator without a target');
  assert.match(rows[1].textContent, /bob · Rule/);
});

test('empty history', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${HISTORY}`]: { body: { history: [] } } }));
  await mountView();
  assert.match(bodyText(), /No AI assists have been used yet\./);
});

test('loading state while waiting', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ [`GET ${CONFIG}`]: async () => { await g.wait(); return { body: cfg() }; } }));
  h.mount(AiAdminView);
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading/);
  assert.equal(buttonByText(/Refreshing/).disabled, true);
  assert.equal(q('.lh-card'), null);
  await g.open();
  assert.match(bodyText(), /LLM Enabled/);
});

test('errors (403, 500, offline) are shown and hide stale data; Refresh recovers', async () => {
  signIn(ADMIN);
  let mode = 403;
  const api = h.mockApi(routes({
    [`GET ${HISTORY}`]: () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: historyBody() } : { status: mode, body: { error: mode === 403 ? 'Administrator access required' : 'history unavailable' } }),
  }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /Administrator access required/);
  mode = 500;
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /history unavailable/);
  mode = 'net';
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Refresh'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /explain_error/);
  assert.equal(api.callsTo('GET', CONFIG).length, 4);
});

test('unmounting during a request is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ [`GET ${CONFIG}`]: async () => { await g.wait(); return { body: cfg() }; } }));
  const w = h.mount(AiAdminView);
  await flush();
  w.unmount();
  await g.open();
});
