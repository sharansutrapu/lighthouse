import '../../helpers/dom.js';
import test, { afterEach, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import PostureView from '../../../src/features/posture/PostureView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, key, setValue, gate, flush } from '../_shared/_helpers.js';

const h = harness();
const realSetInterval = globalThis.setInterval;
const realClearInterval = globalThis.clearInterval;
afterEach(async () => {
  globalThis.setInterval = realSetInterval;
  globalThis.clearInterval = realClearInterval;
  delete document.hidden;
  await h.done();
});

// Rows sort by last_seen, so findings built in the same test must share one timestamp;
// separate new Date() calls can differ by a millisecond and reorder the table.
let seenAt = new Date().toISOString();
beforeEach(() => {
  seenAt = new Date().toISOString();
});

const finding = (over = {}) => ({
  id: 1,
  severity: 'high',
  status: 'open',
  subject_kind: 'container',
  subject: 'web',
  title: 'Runs privileged',
  rule_id: 'CT-001',
  detail: 'privileged mode is on',
  remediation: 'Remove privileged',
  first_seen: seenAt,
  last_seen: seenAt,
  ...over,
});
const summary = (over = {}) => ({
  score: 72,
  grade: 'fair',
  delta: -3,
  trend: [{ time: 'a', score: 80 }, { time: 'b', score: 72 }],
  counts: { critical: 1, high: 2, medium: 0, low: 1, info: 0 },
  accepted: 1,
  evaluated_at: new Date().toISOString(),
  evaluating: false,
  host_visible: true,
  scope: { remote_containers_not_evaluated: 0 },
  changes: { baseline: false, new: [{ id: 9, severity: 'high', title: 'Fresh issue', subject: 'db' }], new_total: 8, resolved: [{ id: 8, title: 'Old issue', subject: 'web' }], resolved_total: 1 },
  projects: [{ name: 'shop', score: 80, grade: 'good', counts: { high: 1 } }],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/posture/summary': { body: summary() },
    'GET /api/posture/findings': { body: { findings: [finding()], total: 1 } },
    'GET /api/operations': { body: [] },
    'GET /api/containers': { body: [{ id: 'abc', name: 'web' }, { id: 'rem', name: 'cache', is_remote: true }] },
    ...over,
  };
}

async function mountView(path = '/') {
  const res = await h.mountWithRouter(PostureView, {}, [], path);
  await flush(8);
  return res;
}

test('renders score, grade, delta, counts, what changed and projects with typical data', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  const text = bodyText();
  assert.match(q('svg').getAttribute('aria-label'), /Posture score 72/);
  assert.match(text, /Fair/);
  assert.match(text, /-3 since the previous snapshot/);
  assert.match(text, /4 open findings · 1 accepted/);
  assert.match(text, /8 new and 1 resolved since the previous evaluation/);
  assert.match(text, /Fresh issue/);
  assert.match(text, /and 7 more/);
  assert.match(text, /Old issue/);
  assert.match(text, /shop/);
  assert.match(text, /Last evaluated just now/);
  assert.equal(api.callsTo('GET', '/api/posture/findings')[0].query.status, 'open');
  assert.equal(api.callsTo('GET', '/api/posture/findings')[0].query.limit, '500');
  assert.deepEqual(api.unmatched, []);
});

test('loading spinner first; load errors can be retried', async () => {
  signIn(ADMIN);
  const g = gate();
  let fail = true;
  h.mockApi(routes({
    'GET /api/posture/summary': async () => {
      await g.wait();
      return fail ? { status: 500, body: { error: 'evaluator crashed' } } : { body: summary() };
    },
  }));
  await h.mountWithRouter(PostureView, {});
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading posture/);
  await g.open();
  assert.match(q('[role="alert"]').textContent, /Could not load the posture/);
  assert.match(q('[role="alert"]').textContent, /evaluator crashed/);
  fail = false;
  await click(buttonByText('Try again'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /Open findings/);
});

test('offline summary shows an unreachable message', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/summary': { networkError: true } }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
});

test('non-admin view: no Scan now, no Host tab, no Accept risk, and an explanation instead of a score', async () => {
  signIn(VIEWER);
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ score: null, grade: '', host_visible: false, delta: null, trend: [] }) } }));
  await mountView();
  assert.equal(buttonByText(/Scan now|Scanning/), undefined);
  assert.equal(qa('[role="tab"]').map((t) => t.textContent.trim().split(' ')[0]).join(','), 'Containers,Images');
  assert.equal(buttonByText('Accept risk'), undefined);
  assert.match(bodyText(), /shown to administrators and accounts with system health access/);
  assert.match(q('svg').getAttribute('aria-label'), /No posture score yet/);
});

test('system health accounts may scan but not accept risk', async () => {
  signIn({ ...VIEWER, can_view_system_health: true });
  h.mockApi(routes());
  await mountView();
  assert.ok(buttonByText('Scan now'));
  assert.equal(buttonByText('Accept risk'), undefined);
});

test('remote container notice is pluralised', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ scope: { remote_containers_not_evaluated: 3 } }) } }));
  await mountView();
  assert.match(q('[role="note"]').textContent, /3 containers on connected nodes are not covered/);
});

test('Scan now posts once, is disabled while running, toasts the result and reloads', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ 'POST /api/posture/scan': async () => { await g.wait(); return { body: { containers: 4, images: 6, score: 88 } }; } }));
  await mountView();
  const before = api.callsTo('GET', '/api/posture/summary').length;
  await click(buttonByText('Scan now'));
  const busy = buttonByText('Scanning…');
  assert.equal(busy.disabled, true);
  await click(busy);
  await g.open();
  assert.equal(api.callsTo('POST', '/api/posture/scan').length, 1);
  assert.equal(sharedState.toast.title, 'Scan finished');
  assert.match(sharedState.toast.message, /Evaluated 4 containers and 6 images; score 88/);
  assert.equal(api.callsTo('GET', '/api/posture/summary').length, before + 1);
});

test('scan failures: 429 rate limit, 403, 503 and offline are surfaced; 409 reloads', async () => {
  signIn(ADMIN);
  let res = { status: 429, body: { retry_after_seconds: 12 } };
  const api = h.mockApi(routes({ 'POST /api/posture/scan': () => res }));
  await mountView();
  await click(buttonByText('Scan now'));
  assert.equal(sharedState.toast.title, 'Scanned moments ago');
  assert.match(sharedState.toast.message, /12 seconds/);
  const loads = api.callsTo('GET', '/api/posture/summary').length;
  assert.equal(loads, 1, 'a rejected scan does not reload');

  res = { status: 403, body: { error: 'nope' } };
  await click(buttonByText('Scan now'));
  assert.equal(sharedState.toast.title, 'Not allowed');
  res = { status: 503, body: {} };
  await click(buttonByText('Scan now'));
  assert.equal(sharedState.toast.title, 'Docker unavailable');
  res = { networkError: true };
  await click(buttonByText('Scan now'));
  assert.equal(sharedState.toast.title, 'Scan failed');
  assert.match(sharedState.toast.message, /unreachable/);
  res = { status: 409, body: {} };
  await click(buttonByText('Scan now'));
  assert.equal(sharedState.toast.title, 'Scan in progress');
  assert.equal(api.callsTo('GET', '/api/posture/summary').length, 2);
});

test('while an evaluation runs, Scan now is disabled and says so', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ evaluating: true }) } }));
  await mountView();
  assert.equal(buttonByText('Scanning…').disabled, true);
  assert.match(bodyText(), /An evaluation is running now\./);
  await click(buttonByText('Scanning…'));
  assert.equal(api.callsTo('POST', '/api/posture/scan').length, 0);
});

test('findings table: search, severity filter, tabs and empty-filter message', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/posture/findings': {
      body: {
        findings: [
          finding({ id: 1, title: 'Alpha issue', severity: 'critical' }),
          finding({ id: 2, title: 'Beta issue', severity: 'low', subject: 'db', project: 'shop' }),
          finding({ id: 3, title: 'Image issue', subject_kind: 'image', subject: 'nginx:1' }),
          finding({ id: 4, title: 'Host issue', subject_kind: 'host', subject: 'host' }),
        ],
        total: 4,
      },
    },
  }));
  await mountView();
  assert.equal(qa('tbody tr').length >= 2, true);
  assert.match(bodyText(), /Alpha issue/);
  assert.doesNotMatch(bodyText(), /Image issue/, 'only the active tab is listed');
  assert.deepEqual(qa('[role="tab"]').map((t) => t.querySelector('.pst-tab-n').textContent), ['2', '1', '1']);

  await setValue(q('#pst-search'), 'beta');
  assert.doesNotMatch(bodyText(), /Alpha issue/);
  assert.match(bodyText(), /Beta issue/);
  await setValue(q('#pst-search'), 'zzz-nothing');
  assert.match(bodyText(), /No findings match these filters/);
  await setValue(q('#pst-search'), '');

  await click(qa('.pst-count').find((b) => /critical/.test(b.textContent)));
  assert.doesNotMatch(bodyText(), /Beta issue/);
  assert.equal(qa('.pst-count').find((b) => /critical/.test(b.textContent)).getAttribute('aria-pressed'), 'true');
  await click(qa('.pst-count').find((b) => /critical/.test(b.textContent)));
  assert.match(bodyText(), /Beta issue/, 'clicking again clears the filter');

  await click(qa('[role="tab"]')[1]);
  assert.match(bodyText(), /Image issue/);
  assert.equal(qa('[role="tab"]')[1].getAttribute('aria-selected'), 'true');
  await click(qa('[role="tab"]')[2]);
  assert.match(bodyText(), /Docker host/);
});

test('arrow keys, Home and End move between tabs', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  const list = q('[role="tablist"]');
  const selected = () => qa('[role="tab"]').findIndex((t) => t.getAttribute('aria-selected') === 'true');
  assert.equal(selected(), 0);
  await key(list, 'ArrowRight');
  assert.equal(selected(), 1);
  await key(list, 'End');
  assert.equal(selected(), 2);
  await key(list, 'ArrowRight');
  assert.equal(selected(), 0, 'wraps around');
  await key(list, 'ArrowLeft');
  assert.equal(selected(), 2);
  await key(list, 'Home');
  assert.equal(selected(), 0);
});

test('opens on the first tab that has findings', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: { findings: [finding({ subject_kind: 'image', title: 'Only image', subject: 'img' })], total: 1 } } }));
  await mountView();
  assert.equal(qa('[role="tab"]')[1].getAttribute('aria-selected'), 'true');
  assert.match(bodyText(), /Only image/);
});

test('?subject= in the URL pre-fills the search box', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: { findings: [finding({ subject: 'web' }), finding({ id: 2, subject: 'db', title: 'DB thing' })], total: 2 } } }));
  await mountView('/posture?subject=db');
  assert.equal(q('#pst-search').value, 'db');
  assert.match(bodyText(), /DB thing/);
  assert.doesNotMatch(bodyText(), /Runs privileged/);
});

test('group by shows headings with counts', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: { findings: [finding({ id: 1 }), finding({ id: 2, title: 'Second' }), finding({ id: 3, subject: 'db', title: 'Third' })], total: 3 } } }));
  await mountView();
  await setValue(q('#pst-group'), 'subject');
  const headings = qa('.pst-group-row').map((r) => r.textContent.replace(/\s+/g, ' ').trim());
  assert.equal(headings.length, 2);
  assert.match(headings[0], /^web 2/);
});

test('empty states: nothing evaluated yet, no open findings, and a non-open status', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/posture/summary': { body: summary({ evaluated_at: '' }) },
    'GET /api/posture/findings': { body: { findings: [], total: 0 } },
  }));
  await mountView();
  assert.match(bodyText(), /Nothing evaluated yet/);
  assert.match(bodyText(), /Administrators can start one with Scan now/);
  assert.match(bodyText(), /No evaluation has run yet/);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: { findings: [], total: 0 } } }));
  await mountView();
  assert.match(bodyText(), /No open findings/);
  assert.match(bodyText(), /Every container you can see passes the checks/);
  await setValue(q('#pst-status'), 'fixed');
  assert.match(bodyText(), /There is nothing with this status/);
  assert.ok(api);
});

test('changing the status reloads with that status; a slow older answer cannot replace the newer one', async () => {
  signIn(ADMIN);
  const slow = gate();
  const api = h.mockApi(routes({
    'GET /api/posture/findings': async (req) => {
      if (req.query.status === 'accepted') await slow.wait();
      const title = req.query.status === 'accepted' ? 'Accepted one' : req.query.status === 'fixed' ? 'Fixed one' : 'Open one';
      return { body: { findings: [finding({ title, status: req.query.status })], total: 1 } };
    },
  }));
  await mountView();
  await setValue(q('#pst-status'), 'accepted');
  await setValue(q('#pst-status'), 'fixed');
  assert.deepEqual(api.callsTo('GET', '/api/posture/findings').map((c) => c.query.status), ['open', 'accepted', 'fixed']);
  assert.match(bodyText(), /Fixed one/);
  await slow.open();
  assert.match(bodyText(), /Fixed one/);
  assert.doesNotMatch(bodyText(), /Accepted one/);
});

test('a findings error keeps the summary and offers Try again', async () => {
  signIn(ADMIN);
  let fail = true;
  h.mockApi(routes({ 'GET /api/posture/findings': () => (fail ? { status: 500, body: { error: 'list failed' } } : { body: { findings: [finding()], total: 1 } }) }));
  await mountView();
  assert.match(q('[role="alert"]').textContent, /Could not load the findings: list failed/);
  assert.match(bodyText(), /Open findings/);
  fail = false;
  await click(buttonByText('Try again'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /Runs privileged/);
});

test('a truncated list says how many are shown', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: { findings: [finding()], total: 900, truncated: true } } }));
  await mountView();
  assert.match(bodyText(), /Showing the 1 most serious of 900 findings\./);
});

test('row details toggle with evidence and history; accepted and fixed rows show their pills', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/posture/findings': {
      body: {
        findings: [
          finding({ id: 1, evidence: { new_ports: '80,443', cap_add: 'SYS_ADMIN' }, fix: { description: 'Use a safer setting', label: 'X', url: '/settings' } }),
          finding({ id: 2, status: 'accepted', title: 'Accepted', accepted_by: 'root', accepted_reason: 'ok for now', accepted_until: '2030-01-01T00:00:00Z' }),
          finding({ id: 3, status: 'fixed', title: 'Fixed', fixed_at: new Date().toISOString() }),
        ],
        total: 3,
      },
    },
  }));
  await mountView();
  assert.match(bodyText(), /Accepted until/);
  assert.match(bodyText(), /Fixed just now/);
  const details = buttonByText('Details');
  assert.equal(details.getAttribute('aria-expanded'), 'false');
  await click(details);
  assert.match(bodyText(), /How to fix/);
  assert.match(bodyText(), /Use a safer setting/);
  assert.match(bodyText(), /New ports.*80,443/);
  assert.match(bodyText(), /Cap add.*SYS_ADMIN/);
  assert.equal(buttonByText('Hide details').getAttribute('aria-expanded'), 'true');
  await click(buttonByText('Hide details'));
  assert.doesNotMatch(bodyText(), /How to fix/);
});

test('container subjects link by ID when the container is local and known', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: { findings: [finding({ subject: 'web' }), finding({ id: 2, subject: 'cache', title: 'Remote' })], total: 2 } } }));
  await mountView();
  const links = qa('td.pst-subject a');
  assert.equal(links.length, 1);
  assert.equal(links[0].getAttribute('href'), '/containers/abc');
  assert.match(qa('td.pst-subject')[1].textContent, /cache/, 'a remote container is shown as plain text');
});

test('op fixes are disabled when the operations list says the account cannot run them', async () => {
  signIn(VIEWER);
  h.mockApi(routes({
    'GET /api/operations': { body: [{ id: 'op.locked', can_run: false }, { id: 'op.free', can_run: true }] },
    'GET /api/posture/findings': {
      body: {
        findings: [
          finding({ id: 1, fix: { op_id: 'op.locked', label: 'Locked fix' } }),
          finding({ id: 2, title: 'Free', fix: { op_id: 'op.free', label: 'Free fix' } }),
          finding({ id: 3, title: 'Unknown', fix: { op_id: 'op.unknown', label: 'Unknown fix' } }),
        ],
        total: 3,
      },
    },
  }));
  await mountView();
  assert.equal(buttonByText('Locked fix').disabled, true);
  assert.match(buttonByText('Locked fix').title, /Not permitted/);
  assert.equal(buttonByText('Free fix').disabled, false);
  assert.equal(buttonByText('Unknown fix').disabled, false);
});

test('applying a fix: dry run, apply, toast, reload and a delayed re-check that unmount cancels', async () => {
  signIn(ADMIN);
  const pending = [];
  const realSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms, ...rest) => (ms === 5000 ? (pending.push(fn), pending.length) : realSetTimeout(fn, ms, ...rest));
  try {
    const api = h.mockApi(routes({
      'GET /api/posture/findings': { body: { findings: [finding({ fix: { op_id: 'x.y', label: 'Fix it', params: { container: 'web' } } })], total: 1 } },
      'POST /api/operations/x.y/run': (req) => (req.json.dry_run ? { body: { run: { status: 'dry_run' }, plan: 'p' } } : { body: { run: { status: 'succeeded' }, result: { message: 'Done fixing' } } }),
    }));
    await mountView();
    await click(buttonByText('Fix it'));
    assert.ok(q('[role="dialog"]'));
    await click(buttonByText('Apply fix'));
    assert.equal(q('[role="dialog"]'), null);
    assert.equal(sharedState.toast.title, 'Fix applied');
    assert.equal(api.callsTo('GET', '/api/posture/findings').length, 2);
    assert.equal(pending.length, 1);
    pending[0]();
    await flush();
    assert.equal(api.callsTo('GET', '/api/posture/findings').length, 3);
  } finally {
    globalThis.setTimeout = realSetTimeout;
  }
});

test('accepting a risk: admin-only button, dialog validation, POST and reload', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/posture/findings/1/accept': { body: {} } }));
  await mountView();
  await click(buttonByText('Accept risk'));
  assert.match(q('[role="dialog"]').textContent, /Accept this risk/);
  q('#pst-accept-form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
  assert.match(q('[role="alert"]').textContent, /Please give a reason/);
  assert.equal(api.callsTo('POST', '/api/posture/findings/1/accept').length, 0);
  await setValue(q('#pst-accept-reason'), 'Known and tolerated');
  q('#pst-accept-form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/posture/findings/1/accept')[0].json, { reason: 'Known and tolerated', days: 30 });
  assert.equal(q('[role="dialog"]'), null);
  assert.equal(sharedState.toast.title, 'Risk accepted');
  assert.equal(api.callsTo('GET', '/api/posture/findings').length, 2);
});

test('cancelling the accept dialog changes nothing', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  await click(buttonByText('Accept risk'));
  await click(buttonByText('Cancel'));
  assert.equal(q('[role="dialog"]'), null);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});

test('Reopen an accepted finding: POST /unaccept once, disabled meanwhile, toast on success and on failure', async () => {
  signIn(ADMIN);
  const g = gate();
  let fail = false;
  const api = h.mockApi(routes({
    'GET /api/posture/findings': { body: { findings: [finding({ id: 7, status: 'accepted', title: 'Tolerated', subject: 'db/x' })], total: 1 } },
    'POST /api/posture/findings/:id/unaccept': async () => { await g.wait(); return fail ? { status: 403, body: { error: 'Admins only' } } : { body: {} }; },
  }));
  await mountView();
  await click(buttonByText('Reopen'));
  assert.equal(buttonByText('Reopening…').disabled, true);
  await click(buttonByText('Reopening…'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/posture/findings/7/unaccept').length, 1);
  assert.equal(sharedState.toast.title, 'Reopened');
  assert.match(sharedState.toast.message, /Tolerated on db\/x is open again/);

  fail = true;
  await click(buttonByText('Reopen'));
  assert.equal(sharedState.toast.title, 'Could not reopen');
  assert.equal(sharedState.toast.message, 'Admins only');
});

test('Refresh reloads silently; the page polls every 60 s but not while hidden or a dialog is open', async () => {
  signIn(ADMIN);
  let tick = null;
  let intervalMs = null;
  const cleared = [];
  globalThis.setInterval = (fn, ms) => { tick = fn; intervalMs = ms; return 4242; };
  globalThis.clearInterval = (id) => cleared.push(id);
  const api = h.mockApi(routes());
  const { wrapper } = await mountView();
  assert.equal(intervalMs, 60000);
  const count = () => api.callsTo('GET', '/api/posture/summary').length;
  assert.equal(count(), 1);
  await click(buttonByText('Refresh'));
  assert.equal(count(), 2);

  tick();
  await flush();
  assert.equal(count(), 3);

  Object.defineProperty(document, 'hidden', { configurable: true, value: true });
  tick();
  await flush();
  assert.equal(count(), 3, 'no polling in a hidden tab');
  delete document.hidden;

  await click(buttonByText('Accept risk'));
  tick();
  await flush();
  assert.equal(count(), 3, 'no polling while a dialog is open');
  await click(buttonByText('Cancel'));

  wrapper.unmount();
  assert.ok(cleared.includes(4242), 'unmount stops the poll');
});

test('answers arriving after unmount are ignored', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ 'GET /api/posture/summary': async () => { await g.wait(); return { body: summary() }; } }));
  const { wrapper } = await h.mountWithRouter(PostureView, {});
  await flush();
  wrapper.unmount();
  await g.open();
  assert.ok(api.callsTo('GET', '/api/posture/summary').length >= 1);
});
