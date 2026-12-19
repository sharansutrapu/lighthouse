import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import ReportsView from '../../../src/features/reports/ReportsView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, buttonByText, click, flush } from '../_shared/_helpers.js';

const h = harness();
const realCreate = URL.createObjectURL;
afterEach(async () => {
  URL.createObjectURL = realCreate;
  await h.done();
});

const PREVIEW = '/api/reports/preview';
const SUBS = '/api/reports/subscriptions';
const RUNS = '/api/reports/runs';
const sub = (over = {}) => ({ id: 4, name: 'Weekly ops', window: '7d', schedule: 'weekly', channel: 'email', recipient: 'ops@example.com', last_sent_at: null, ...over });
const routes = (over = {}) => ({
  [`GET ${PREVIEW}`]: { body: { generated_at: new Date().toISOString(), sections: [] } },
  [`GET ${SUBS}`]: { body: { subscriptions: [sub()] } },
  [`GET ${RUNS}`]: { body: { runs: [] } },
  ...over,
});
async function mountReports() {
  h.mount(ConfirmDialog);
  const w = h.mount(ReportsView);
  await flush(6);
  return w;
}

test('null subscription and delivery lists render as empty without an error', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${SUBS}`]: { text: 'null' }, [`GET ${RUNS}`]: { text: 'null' } }));
  await mountReports();
  assert.equal(q('[role="alert"]'), null);
  assert.doesNotMatch(bodyText(), /Weekly ops/);
});

test('a download that fails without a message falls back to a generic toast', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${PREVIEW}`]: { text: 'a,b' } }));
  URL.createObjectURL = () => { throw new Error(''); };
  await mountReports();
  await click(buttonByText('Export CSV'));
  assert.equal(sharedState.toast.title, 'Download failed');
  assert.equal(sharedState.toast.message, 'The report could not be downloaded.');
  assert.equal(buttonByText('Export CSV').disabled, false);
});

test('the delivery history is refreshed from a null answer after sending', async () => {
  signIn(ADMIN);
  let runsCalls = 0;
  h.mockApi(routes({
    [`GET ${RUNS}`]: () => { runsCalls += 1; return runsCalls === 1 ? { body: { runs: [] } } : { text: 'null' }; },
    'POST /api/reports/send': { body: {} },
  }));
  await mountReports();
  await click(buttonByText('Send now'));
  assert.equal(sharedState.toast.title, 'Report sent');
  assert.equal(runsCalls, 2);
  assert.equal(q('[role="alert"]'), null);
});

test('a webhook subscription whose recipient is not a URL shows a generic label', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${SUBS}`]: { body: { subscriptions: [sub({ channel: 'webhook', recipient: 'not a url' })] } } }));
  await mountReports();
  assert.match(bodyText(), /webhook/);
  assert.doesNotMatch(bodyText(), /not a url/);
});
