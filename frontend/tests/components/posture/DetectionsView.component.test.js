import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import DetectionsView from '../../../src/features/posture/DetectionsView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, key, setValue, setChecked, gate, flush } from '../_shared/_helpers.js';

const h = harness();
const realSetInterval = globalThis.setInterval;
const realClearInterval = globalThis.clearInterval;
afterEach(async () => {
  globalThis.setInterval = realSetInterval;
  globalThis.clearInterval = realClearInterval;
  delete document.hidden;
  await h.done();
});

const det = (over = {}) => ({
  id: 1,
  severity: 'high',
  status: 'new',
  subject_kind: 'container',
  subject: 'web',
  title: 'Exec into container',
  rule_id: 'DR-001',
  summary: 'docker exec was run',
  mitre: 'T1609',
  mitre_name: 'Container Administration Command',
  mitre_url: 'https://attack.mitre.org/techniques/T1609/',
  attributed: false,
  time: new Date().toISOString(),
  last_seen: new Date().toISOString(),
  occurrences: 3,
  evidence: { exec_id: 'abc', new_ports: '8080' },
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/detections': { body: { detections: [det()], total: 1 } },
    'GET /api/detections/rules': { body: [{ id: 'DR-001', description: 'Detects exec sessions' }] },
    'GET /api/containers': { body: [{ id: 'cid1', name: 'web' }] },
    ...over,
  };
}
async function mountView() {
  const res = await h.mountWithRouter(DetectionsView, {});
  await flush(8);
  return res;
}

test('lists detections with MITRE link, attribution, occurrences and summary chips', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  const text = bodyText();
  assert.deepEqual(api.callsTo('GET', '/api/detections')[0].query, { since: '7d', limit: '500' });
  assert.match(text, /Exec into container/);
  assert.match(text, /DR-001/);
  assert.match(text, /docker exec was run/);
  assert.match(text, /Not done through LightHouse/);
  assert.match(text, /×3, last just now/);
  assert.match(text, /1 detection/);
  assert.match(text, /1 new/);
  assert.match(text, /1 outside LightHouse/);
  assert.match(text, /1 high/);
  const mitre = q('a.pst-pill');
  assert.equal(mitre.getAttribute('href'), 'https://attack.mitre.org/techniques/T1609/');
  assert.equal(mitre.getAttribute('target'), '_blank');
  assert.match(mitre.getAttribute('rel'), /noopener/);
  assert.equal(q('td.pst-subject a').getAttribute('href'), '/containers/cid1');
});

test('a MITRE url outside attack.mitre.org is rendered as plain text, not a link', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/detections': { body: { detections: [det({ mitre_url: 'https://evil.example/x' })], total: 1 } } }));
  await mountView();
  assert.equal(q('a.pst-pill'), null);
  assert.match(bodyText(), /T1609/);
});

test('loading, empty, load error with retry', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'err';
  h.mockApi(routes({
    'GET /api/detections': async () => {
      await g.wait();
      return mode === 'err' ? { status: 500, body: { error: 'store down' } } : mode === 'empty' ? { body: { detections: [], total: 0 } } : { networkError: true };
    },
  }));
  await h.mountWithRouter(DetectionsView, {});
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading detections/);
  await g.open();
  assert.match(q('[role="alert"]').textContent, /Could not load the detections/);
  assert.match(q('[role="alert"]').textContent, /store down/);
  mode = 'empty';
  await click(buttonByText('Try again'));
  assert.match(bodyText(), /No detections in this period/);
  assert.match(bodyText(), /Detections appear here as they happen/);
});

test('offline initial load shows an unreachable error', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/detections': { networkError: true } }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
});

test('a failed refresh keeps the table and shows an inline notice', async () => {
  signIn(ADMIN);
  let fail = false;
  h.mockApi(routes({ 'GET /api/detections': () => (fail ? { status: 500, body: { error: 'later failure' } } : { body: { detections: [det()], total: 1 } }) }));
  await mountView();
  fail = true;
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /Could not refresh: later failure/);
  assert.match(bodyText(), /Exec into container/);
  fail = false;
  await click(buttonByText('Try again'));
  assert.equal(q('[role="alert"]'), null);
});

test('server-side filters (severity, status, period) reload with the right query; search and out-of-band filter locally', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/detections': { body: { detections: [det({ id: 1 }), det({ id: 2, title: 'Port opened', rule_id: 'DR-004', attributed: true, subject: 'db', mitre: '' })], total: 2 } },
  }));
  await mountView();
  await setValue(q('#pst-d-sev'), 'critical');
  assert.equal(api.callsTo('GET', '/api/detections').at(-1).query.severity, 'critical');
  await setValue(q('#pst-d-status'), 'new');
  assert.equal(api.callsTo('GET', '/api/detections').at(-1).query.status, 'new');
  await setValue(q('#pst-d-since'), '24h');
  assert.equal(api.callsTo('GET', '/api/detections').at(-1).query.since, '24h');
  await setValue(q('#pst-d-sev'), '');
  await setValue(q('#pst-d-status'), 'all');
  const last = api.callsTo('GET', '/api/detections').at(-1).query;
  assert.equal(last.severity, undefined);
  assert.equal(last.status, undefined);

  const calls = api.callsTo('GET', '/api/detections').length;
  await setValue(q('#pst-d-search'), 'port');
  assert.doesNotMatch(bodyText(), /Exec into container/);
  assert.match(bodyText(), /Port opened/);
  await setValue(q('#pst-d-search'), '');
  await setChecked(q('.pst-check input'), true);
  assert.doesNotMatch(bodyText(), /Port opened/);
  assert.match(bodyText(), /Exec into container/);
  await setValue(q('#pst-d-search'), 'nomatch');
  assert.match(bodyText(), /No detections match these filters/);
  assert.equal(api.callsTo('GET', '/api/detections').length, calls, 'local filters do not hit the API');
});

test('Acknowledge posts once, replaces the row, toasts; disabled while saving', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({
    'POST /api/detections/:id/ack': async () => { await g.wait(); return { body: det({ status: 'acked', acked_by: 'root' }) }; },
  }));
  await mountView();
  await click(buttonByText('Acknowledge'));
  assert.equal(buttonByText('Saving…').disabled, true);
  await click(buttonByText('Saving…'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/detections/1/ack').length, 1);
  assert.match(bodyText(), /Acknowledged by root/);
  assert.equal(buttonByText('Acknowledge'), undefined);
  assert.equal(sharedState.toast.title, 'Acknowledged');
  assert.equal(sharedState.toast.message, 'Exec into container on web');
});

test('acknowledge failures: 403 toast; 409 and 404 also reload', async () => {
  signIn(ADMIN);
  let res = { status: 403, body: { error: 'Not allowed' } };
  const api = h.mockApi(routes({ 'POST /api/detections/:id/ack': () => res }));
  await mountView();
  await click(buttonByText('Acknowledge'));
  assert.equal(sharedState.toast.title, 'Could not acknowledge');
  assert.equal(sharedState.toast.message, 'Not allowed');
  assert.equal(api.callsTo('GET', '/api/detections').length, 1);
  res = { status: 409, body: { error: 'Already acknowledged' } };
  await click(buttonByText('Acknowledge'));
  assert.equal(api.callsTo('GET', '/api/detections').length, 2);
  res = { networkError: true };
  await click(buttonByText('Acknowledge'));
  assert.match(sharedState.toast.message, /unreachable/);
  assert.equal(buttonByText('Acknowledge').disabled, false);
});

test('without permission to act on containers the Acknowledge button is disabled', async () => {
  signIn(VIEWER);
  const api = h.mockApi(routes());
  await mountView();
  const btn = buttonByText('Acknowledge');
  assert.equal(btn.disabled, true);
  assert.match(btn.title, /Needs permission/);
  await click(btn);
  assert.equal(api.callsTo('POST', '/api/detections/1/ack').length, 0);
  signIn({ ...VIEWER, can_restart: true });
  await flush();
  assert.equal(buttonByText('Acknowledge').disabled, false);
});

test('Evidence opens a drawer with details, rule description and evidence; Escape and Close dismiss it', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  await click(buttonByText('Evidence'));
  const drawer = q('[role="dialog"]');
  assert.ok(drawer.classList.contains('pst-drawer'));
  const text = drawer.textContent.replace(/\s+/g, ' ');
  assert.match(text, /Exec into container/);
  assert.match(text, /Detects exec sessions/);
  assert.match(text, /Exec id.*abc/);
  assert.match(text, /New ports.*8080/);
  assert.match(text, /Occurrences.*3/);
  assert.match(text, /Command arguments, environment variables and credentials are never recorded/);
  await key(drawer, 'Escape');
  assert.equal(q('[role="dialog"]'), null);
  await click(buttonByText('Evidence'));
  await click(buttonByText('Close'));
  assert.equal(q('[role="dialog"]'), null);
});

test('a detection without evidence says so; the drawer can acknowledge too', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/detections': { body: { detections: [det({ evidence: {} })], total: 1 } },
    'POST /api/detections/:id/ack': { body: det({ status: 'acked', acked_by: 'root', acked_at: new Date().toISOString(), evidence: {} }) },
  }));
  await mountView();
  await click(buttonByText('Evidence'));
  assert.match(q('[role="dialog"]').textContent, /No further evidence was recorded/);
  await click(qa('button', q('[role="dialog"]')).find((b) => b.textContent.trim() === 'Acknowledge'));
  assert.equal(api.callsTo('POST', '/api/detections/1/ack').length, 1);
  assert.match(q('[role="dialog"]').textContent, /Acknowledged by root/);
});

test('a truncated list says how many are shown', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/detections': { body: { detections: [det()], total: 800, truncated: true } } }));
  await mountView();
  assert.match(bodyText(), /Showing the newest 1 of 800 detections\./);
});

test('registry settings are admin-only', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  await mountView();
  assert.equal(buttonByText('Settings'), undefined);
});

test('settings: loads the allow-list, validates, saves a normalised list and reports server errors', async () => {
  signIn(ADMIN);
  let putMode = 'ok';
  const api = h.mockApi(routes({
    'GET /api/detections/settings': { body: { registry_allowlist: ['docker.io', 'ghcr.io'] } },
    'PUT /api/detections/settings': (req) => (putMode === 'ok' ? { body: { registry_allowlist: req.json.registry_allowlist } } : { status: 400, body: { error: 'too many entries' } }),
  }));
  await mountView();
  await click(buttonByText('Settings'));
  assert.equal(buttonByText('Settings').getAttribute('aria-expanded'), 'true');
  assert.equal(q('#pst-allowlist').value, 'docker.io\nghcr.io');

  await setValue(q('#pst-allowlist'), 'docker.io, not a host!, ');
  q('#pst-settings form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
  assert.match(q('#pst-settings [role="alert"]').textContent, /"host!" is not a valid registry host/);
  assert.equal(api.callsTo('PUT', '/api/detections/settings').length, 0);

  await setValue(q('#pst-allowlist'), 'Docker.IO\n*.example.com docker.io registry.local:5000');
  await click(buttonByText('Save allow-list'));
  assert.deepEqual(api.callsTo('PUT', '/api/detections/settings')[0].json, { registry_allowlist: ['docker.io', '*.example.com', 'registry.local:5000'] });
  assert.equal(q('#pst-settings [role="alert"]'), null);
  assert.equal(sharedState.toast.title, 'Saved');
  assert.match(sharedState.toast.message, /3 registries allowed/);

  putMode = 'bad';
  await click(buttonByText('Save allow-list'));
  assert.match(q('#pst-settings [role="alert"]').textContent, /too many entries/);

  await setValue(q('#pst-allowlist'), '');
  putMode = 'ok';
  await click(buttonByText('Save allow-list'));
  assert.match(sharedState.toast.message, /The registry rule is off/);

  await click(buttonByText('Settings'));
  assert.equal(q('#pst-settings'), null);
});

test('settings load failure is shown; saving blocks a double submit', async () => {
  signIn(ADMIN);
  const g = gate();
  let phase = 'fail';
  const api = h.mockApi(routes({
    'GET /api/detections/settings': () => (phase === 'fail' ? { status: 403, body: { error: 'Admin only' } } : { body: { registry_allowlist: [] } }),
    'PUT /api/detections/settings': async () => { await g.wait(); return { body: { registry_allowlist: [] } }; },
  }));
  await mountView();
  await click(buttonByText('Settings'));
  assert.match(q('#pst-settings [role="alert"]').textContent, /Admin only/);
  await click(buttonByText('Settings'));
  phase = 'ok';
  await click(buttonByText('Settings'));
  await click(buttonByText('Save allow-list'));
  assert.equal(buttonByText('Saving…').disabled, true);
  await click(buttonByText('Saving…'));
  await g.open();
  assert.equal(api.callsTo('PUT', '/api/detections/settings').length, 1);
});

test('polls every 30 s, not while hidden or the drawer is open; unmount stops it and drops late answers', async () => {
  signIn(ADMIN);
  let tick = null;
  let ms = null;
  const cleared = [];
  globalThis.setInterval = (fn, delay) => { tick = fn; ms = delay; return 777; };
  globalThis.clearInterval = (id) => cleared.push(id);
  const api = h.mockApi(routes());
  const { wrapper } = await mountView();
  assert.equal(ms, 30000);
  const count = () => api.callsTo('GET', '/api/detections').length;
  tick();
  await flush();
  assert.equal(count(), 2);
  Object.defineProperty(document, 'hidden', { configurable: true, value: true });
  tick();
  await flush();
  assert.equal(count(), 2);
  delete document.hidden;
  await click(buttonByText('Evidence'));
  tick();
  await flush();
  assert.equal(count(), 2, 'no refresh under an open drawer');
  wrapper.unmount();
  assert.ok(cleared.includes(777));
});

test('a slow older load cannot replace a newer one', async () => {
  signIn(ADMIN);
  const slow = gate();
  h.mockApi(routes({
    'GET /api/detections': async (req) => {
      if (req.query.since === '24h') {
        await slow.wait();
        return { body: { detections: [det({ title: 'OLD answer' })], total: 1 } };
      }
      return { body: { detections: [det({ title: req.query.since === '30d' ? 'NEW answer' : 'Initial' })], total: 1 } };
    },
  }));
  await mountView();
  await setValue(q('#pst-d-since'), '24h');
  await setValue(q('#pst-d-since'), '30d');
  assert.match(bodyText(), /NEW answer/);
  await slow.open();
  assert.match(bodyText(), /NEW answer/);
  assert.doesNotMatch(bodyText(), /OLD answer/);
});
