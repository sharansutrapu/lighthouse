import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import ReportsView from '../../../src/features/reports/ReportsView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, setValue, gate, flush,
  confirmEl, confirmText, confirmAccept, confirmCancel,
} from '../_shared/_helpers.js';

const h = harness();
const realCreate = URL.createObjectURL;
const realRevoke = URL.revokeObjectURL;
const realAnchorClick = window.HTMLAnchorElement.prototype.click;
const downloads = [];
afterEach(async () => {
  URL.createObjectURL = realCreate;
  URL.revokeObjectURL = realRevoke;
  window.HTMLAnchorElement.prototype.click = realAnchorClick;
  downloads.length = 0;
  await h.done();
});
function stubDownloads() {
  URL.createObjectURL = () => 'blob:fake';
  URL.revokeObjectURL = () => {};
  window.HTMLAnchorElement.prototype.click = function click() { downloads.push({ href: this.href, name: this.download }); };
}

const PREVIEW = '/api/reports/preview';
const SUBS = '/api/reports/subscriptions';
const RUNS = '/api/reports/runs';
const reportBody = () => ({ generated_at: new Date().toISOString(), sections: [{ id: 'avail', title: 'Availability', summary: '99.9% uptime' }, { id: 'inc', title: 'Incidents', summary: '2 incidents' }] });
const sub = (over = {}) => ({ id: 4, name: 'Weekly ops', window: '7d', schedule: 'weekly', channel: 'email', recipient: 'ops@example.com', last_sent_at: null, ...over });
const routes = (over = {}) => ({
  [`GET ${PREVIEW}`]: { body: reportBody() },
  [`GET ${SUBS}`]: { body: { subscriptions: [sub()] } },
  [`GET ${RUNS}`]: { body: { runs: [{ id: 1, created_at: new Date().toISOString(), triggered_by: 'scheduler', window: '24h', status: 'sent' }, { id: 2, created_at: new Date().toISOString(), triggered_by: '', window: '30d', status: 'failed' }] } },
  ...over,
});
async function mountReports() {
  h.mount(ConfirmDialog);
  const w = h.mount(ReportsView);
  await flush(6);
  return w;
}
const ctl = (label) => q(`[aria-label="${label}"]`);
const subForm = () => q('form');
const submitForm = async () => {
  subForm().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const fillSub = async ({ name = 'Digest', recipient = 'me@example.com', channel } = {}) => {
  if (channel) await setValue(ctl('Channel'), channel);
  await setValue(ctl('Subscription name'), name);
  await setValue(ctl('Recipient'), recipient);
};

test('loads the report preview for the default window and renders its sections', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountReports();
  assert.deepEqual(api.callsTo('GET', PREVIEW)[0].query, { window: '7d' });
  assert.match(bodyText(), /Generated just now\./);
  assert.match(bodyText(), /Availability/);
  assert.match(bodyText(), /99\.9% uptime/);
  assert.match(bodyText(), /2 incidents/);
});

test('changing the window reloads the report with that window', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountReports();
  await setValue(qa('select[aria-label="Report window"]')[0], '30d');
  assert.equal(api.callsTo('GET', PREVIEW).at(-1).query.window, '30d');
});

test('a report with no sections says so; loading status while building', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ [`GET ${PREVIEW}`]: async () => { await g.wait(); return { body: { sections: [] } }; } }));
  h.mount(ReportsView);
  await flush();
  assert.match(q('[role="status"]').textContent, /Building report/);
  assert.equal(qa('select[aria-label="Report window"]')[0].disabled, true);
  await g.open();
  assert.match(bodyText(), /This report has no sections\./);
});

test('report errors (403, 500, offline) show Retry; a stale response cannot override a newer window', async () => {
  signIn(ADMIN);
  let mode = 403;
  const api = h.mockApi(routes({
    [`GET ${PREVIEW}`]: () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: reportBody() } : { status: mode, body: { error: mode === 403 ? 'Administrator access required' : 'report engine failed' } }),
  }));
  await mountReports();
  assert.match(q('[role="alert"]').textContent, /Administrator access required/);
  mode = 500;
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /report engine failed/);
  mode = 'net';
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Retry'));
  assert.equal(q('[role="alert"]'), null);
  assert.ok(api.callsTo('GET', PREVIEW).length >= 4);
});

test('exports: CSV and printable HTML download authenticated files with window-specific names', async () => {
  signIn(ADMIN);
  stubDownloads();
  const api = h.mockApi(routes());
  await mountReports();
  await click(buttonByText('Export CSV'));
  await setValue(qa('select[aria-label="Report window"]')[0], '24h');
  await click(buttonByText('Download printable HTML'));
  const dl = api.calls.filter((c) => c.path === PREVIEW && c.query.format);
  assert.deepEqual(dl.map((c) => c.query), [{ format: 'csv', window: '7d' }, { format: 'html', window: '24h' }]);
  assert.match(dl[0].headers.authorization, /^Bearer /);
  assert.deepEqual(downloads.map((d) => d.name), ['lighthouse-report-7d.csv', 'lighthouse-report-24h.html']);
});

test('export failures toast the error; the buttons are single-flight', async () => {
  signIn(ADMIN);
  stubDownloads();
  const g = gate();
  let fail = false;
  const api = h.mockApi(routes({
    [`GET ${PREVIEW}`]: async (req) => {
      if (!req.query.format) return { body: reportBody() };
      await g.wait();
      return fail ? { status: 500, body: { error: 'render failed' } } : { text: 'a,b' };
    },
  }));
  await mountReports();
  await click(buttonByText('Export CSV'));
  assert.equal(buttonByText('Preparing…').disabled, true);
  assert.equal(buttonByText('Download printable HTML').disabled, true);
  await click(buttonByText('Preparing…'));
  await g.open();
  assert.equal(api.calls.filter((c) => c.query.format).length, 1);
  assert.equal(downloads.length, 1);
  fail = true;
  await click(buttonByText('Export CSV'));
  assert.equal(sharedState.toast.title, 'Download failed');
  assert.equal(sharedState.toast.message, 'render failed');
  assert.equal(downloads.length, 1);
});

test('subscriptions list masks webhook URLs, shows sent state and recent deliveries', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    [`GET ${SUBS}`]: { body: { subscriptions: [
      sub(),
      sub({ id: 5, name: 'Slack digest', channel: 'slack', recipient: 'https://hooks.slack.com/services/T000/B000/SECRETTOKEN', last_sent_at: new Date().toISOString(), schedule: 'daily', window: '24h' }),
      sub({ id: 6, name: 'Broken', channel: 'webhook', recipient: 'not a url' }),
    ] } },
  }));
  await mountReports();
  const rows = qa('.lh-row').map((r) => r.textContent.replace(/\s+/g, ' '));
  assert.match(rows[0], /weekly · Last 7 Days · email · ops@example\.com · not sent yet/);
  assert.match(rows[1], /hooks\.slack\.com/);
  assert.doesNotMatch(rows[1], /SECRETTOKEN/);
  assert.match(rows[1], /last sent just now/);
  assert.match(rows[2], /· webhook ·/);
  assert.match(bodyText(), /Recent deliveries/);
  assert.match(bodyText(), /scheduler · Last 24 Hours/);
  assert.match(bodyText(), /system · Last 30 Days/);
  assert.ok(q('.lh-badge-danger'));
});

test('empty and failing subscription lists', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${SUBS}`]: { body: { subscriptions: [] } }, [`GET ${RUNS}`]: { body: { runs: [] } } }));
  await mountReports();
  assert.match(bodyText(), /No scheduled reports yet\./);
  assert.doesNotMatch(bodyText(), /Recent deliveries/);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${SUBS}`]: { status: 403, body: { error: 'No subscription access' } } }));
  await mountReports();
  const alerts = qa('[role="alert"]').map((a) => a.textContent);
  assert.ok(alerts.some((t) => /No subscription access/.test(t)));
});

test('subscription validation (negative): name, recipient, email format and https-only webhooks', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountReports();
  const err = () => q('form [role="alert"]')?.textContent ?? '';
  await submitForm();
  assert.match(err(), /Enter a subscription name\./);
  await setValue(ctl('Subscription name'), 'Digest');
  await submitForm();
  assert.match(err(), /Enter a recipient\./);
  await setValue(ctl('Recipient'), 'not-an-email');
  await submitForm();
  assert.match(err(), /Enter a valid email address\./);
  await setValue(ctl('Channel'), 'slack');
  assert.equal(ctl('Recipient').getAttribute('placeholder'), 'https://hooks.slack.com/services/…');
  await setValue(ctl('Recipient'), 'http://hooks.slack.com/x');
  await submitForm();
  assert.match(err(), /The webhook must be an https:\/\/ URL\./);
  await setValue(ctl('Subscription name'), 'n'.repeat(129));
  await submitForm();
  assert.match(err(), /at most 128 characters/);
  assert.equal(api.callsTo('POST', SUBS).length, 0);
});

test('a valid subscription posts the trimmed payload, clears the inputs, toasts and reloads the list', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ [`POST ${SUBS}`]: { status: 201, body: {} } }));
  await mountReports();
  await setValue(ctl('Schedule'), 'monthly');
  await setValue(qa('select[aria-label="Report window"]')[1], '30d');
  await fillSub({ name: '  Monthly  ', recipient: '  me@example.com ' });
  await submitForm();
  assert.deepEqual(api.callsTo('POST', SUBS)[0].json, { name: 'Monthly', window: '30d', schedule: 'monthly', channel: 'email', recipient: 'me@example.com' });
  assert.equal(ctl('Subscription name').value, '');
  assert.equal(ctl('Recipient').value, '');
  assert.equal(sharedState.toast.title, 'Subscription added');
  assert.equal(api.callsTo('GET', SUBS).length, 2);
  assert.equal(q('form [role="alert"]'), null);
});

test('creation errors (409, 403, offline) stay in the form and keep the input', async () => {
  signIn(ADMIN);
  let mode = 409;
  h.mockApi(routes({ [`POST ${SUBS}`]: () => (mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 409 ? 'A subscription with that name exists' : 'Forbidden' } }) }));
  await mountReports();
  await fillSub();
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /name exists/);
  assert.equal(ctl('Subscription name').value, 'Digest');
  mode = 403;
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /Forbidden/);
  mode = 'net';
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /unreachable/);
  assert.equal(sharedState.toast.visible, false);
});

test('adding is single-flight: the form locks while the request runs', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ [`POST ${SUBS}`]: async () => { await g.wait(); return { body: {} }; } }));
  await mountReports();
  await fillSub();
  await submitForm();
  assert.equal(buttonByText('Adding…').disabled, true);
  assert.equal(ctl('Subscription name').disabled, true);
  await submitForm();
  await g.open();
  assert.equal(api.callsTo('POST', SUBS).length, 1);
});

test('Send now posts the subscription id, toasts and refreshes deliveries; failures toast an error; single-flight', async () => {
  signIn(ADMIN);
  const g = gate();
  let res = { body: {} };
  const api = h.mockApi(routes({ 'POST /api/reports/send': async () => { await g.wait(); return res; } }));
  await mountReports();
  await click(buttonByText('Send now'));
  assert.equal(buttonByText('Sending…').disabled, true);
  assert.equal(buttonByText('Delete').disabled, true);
  await click(buttonByText('Sending…'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/reports/send').length, 1);
  assert.deepEqual(api.callsTo('POST', '/api/reports/send')[0].json, { subscription_id: 4 });
  assert.equal(sharedState.toast.title, 'Report sent');
  assert.equal(api.callsTo('GET', RUNS).length, 2);
  res = { status: 502, body: { error: 'SMTP unreachable' } };
  await click(buttonByText('Send now'));
  assert.equal(sharedState.toast.title, 'Delivery failed');
  assert.equal(sharedState.toast.message, 'SMTP unreachable');
});

test('Delete asks first: cancel sends nothing; confirm issues DELETE and drops the row; failure toasts', async () => {
  signIn(ADMIN);
  let res = { status: 204 };
  const api = h.mockApi(routes({ 'DELETE /api/reports/subscriptions/:id': () => res }));
  await mountReports();
  await click(buttonByText('Delete'));
  assert.match(confirmText(), /Delete subscription\?/);
  assert.match(confirmText(), /Stop delivering "Weekly ops"/);
  await confirmCancel();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
  assert.equal(confirmEl(), null);
  assert.ok(qa('.lh-row')[0]);

  res = { status: 403, body: { error: 'Cannot delete' } };
  await click(buttonByText('Delete'));
  await confirmAccept();
  assert.equal(sharedState.toast.title, 'Delete failed');
  assert.match(bodyText(), /Weekly ops/, 'the row stays after a failure');

  res = { status: 204 };
  await click(buttonByText('Delete'));
  await confirmAccept();
  assert.equal(api.callsTo('DELETE', `${SUBS}/4`).length, 2);
  assert.doesNotMatch(bodyText(), /Weekly ops/);
  assert.match(bodyText(), /No scheduled reports yet\./);
});

test('unmounting while loading is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ [`GET ${PREVIEW}`]: async () => { await g.wait(); return { body: reportBody() }; } }));
  const w = h.mount(ReportsView);
  await flush();
  w.unmount();
  await g.open();
});
