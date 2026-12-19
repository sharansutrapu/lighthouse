import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import UpdatesView from '../../../src/features/updates/UpdatesView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, key, setValue, setChecked, gate, flush,
  confirmEl, confirmText, confirmAccept, confirmCancel,
} from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const OPERATOR = { id: 5, username: 'op', is_admin: false, can_start: true };
const READER = { id: 6, username: 'ro', is_admin: false };

const cand = (over = {}) => ({
  subject: 'web',
  node_id: '',
  image: 'nginx:1.27',
  current_digest: 'sha256:aaaaaaaaaaaa1111',
  new_digest: 'sha256:bbbbbbbbbbbb2222',
  update_available: true,
  semver_jump: 'minor',
  status: 'available',
  policy_mode: 'notify',
  ...over,
});
const run = (over = {}) => ({ id: 11, subject: 'web', kind: 'container', image: 'nginx:1.27', previous_image_id: 'sha256:111111111111aaaa', new_image_id: 'sha256:222222222222bbbb', actor_name: 'alice', trigger: 'manual', status: 'succeeded', message: 'updated ok', started_at: new Date().toISOString(), duration_ms: 4200, can_rollback: true, ...over });
const policy = (over = {}) => ({ id: 3, scope: 'container', subject: 'web', mode: 'auto', window: '', cooldown_hours: 24, pin: 'minor', require_scan: true, health_timeout_seconds: 60, ...over });
const approval = (over = {}) => ({ id: 8, subject: 'db', image: 'postgres:16', current_digest: 'sha256:c1', new_digest: 'sha256:c2', requested_by: 'bob', requested_by_id: 99, status: 'pending', created_at: new Date().toISOString(), ...over });

function routes(over = {}) {
  return {
    'GET /api/updates/candidates': { body: [cand(), cand({ subject: 'db', status: 'up_to_date', update_available: false, image: 'postgres:16' })] },
    'GET /api/updates/runs': { body: [run()] },
    'GET /api/updates/policies': { body: [policy()] },
    'GET /api/updates/approvals': { body: [approval()] },
    'GET /api/maintenance-windows': { body: [{ id: 1, name: 'Nightly' }] },
    ...over,
  };
}

async function mountUpdates(path = '/updates', env = {}) {
  Object.assign(sharedState, env);
  h.mount(ConfirmDialog);
  const res = await h.mountWithRouter(UpdatesView, {}, [], path);
  await flush(8);
  return res;
}
const tabBtn = (label) => qa('[role="tab"]').find((t) => t.textContent.trim() === label);
const tabLabels = () => qa('[role="tab"]').map((t) => t.textContent.trim());
const applyDialog = () => q('#up-apply-title')?.closest('[role="dialog"]') ?? null;
const policyDialog = () => q('#up-policy-title')?.closest('[role="dialog"]') ?? null;
const within = (root, re) => buttonByText(re, root);

test('admin sees four tabs, KPIs and the candidate table with badges, digests, gate and release notes', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/updates/candidates': {
      body: [
        cand({
          release_notes_url: 'https://github.com/nginx/nginx/releases',
          gate_summary: { allowed: false, decision: { scanned: true, reasons: [{ message: 'Critical CVE-2024-1' }] }, diff: { available: true, new_count: 2, fixed_count: 1, unchanged_count: 3 } },
        }),
        cand({ subject: 'bad', release_notes_url: 'javascript:alert(1)', status: 'pending_approval', semver_jump: 'major', last_error: 'registry timeout' }),
        cand({ subject: 'db', status: 'up_to_date', update_available: false }),
      ],
    },
  }));
  await mountUpdates();
  assert.deepEqual(tabLabels(), ['Candidates', 'Policies', 'Approvals', 'History & Rollback']);
  const kpis = qa('.up-kpi-val').map((e) => e.textContent);
  assert.deepEqual(kpis, ['2', '1', '1', '1'], 'available, pending approvals, policies, runs');
  const text = bodyText();
  assert.match(text, /3 candidates/);
  assert.match(text, /Minor update/);
  assert.match(text, /Major update/);
  assert.match(text, /aaaaaaaaaaaa → bbbbbbbbbbbb/);
  assert.match(text, /Blocked/);
  assert.match(text, /Critical CVE-2024-1/);
  assert.match(text, /\+2 new · -1 fixed · 3 unchanged/);
  assert.match(text, /Needs approval/);
  assert.match(text, /registry timeout/);
  const links = qa('a.up-link');
  assert.equal(links.length, 1, 'a javascript: release-notes URL is not rendered');
  assert.equal(links[0].getAttribute('href'), 'https://github.com/nginx/nginx/releases');
  assert.match(links[0].getAttribute('rel'), /noopener/);
});

test('request set per role: admins load policies, approvals and windows; others do not', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountUpdates();
  assert.deepEqual(api.calls.map((c) => c.path).sort(), ['/api/maintenance-windows', '/api/updates/approvals', '/api/updates/candidates', '/api/updates/policies', '/api/updates/runs']);
  await h.done();

  signIn(READER);
  const api2 = h.mockApi(routes());
  await mountUpdates();
  assert.deepEqual(api2.calls.map((c) => c.path).sort(), ['/api/updates/candidates', '/api/updates/runs']);
  assert.deepEqual(tabLabels(), ['Candidates', 'History & Rollback']);
});

test('a non-admin who deep-links to an admin tab falls back to candidates', async () => {
  signIn(READER);
  h.mockApi(routes());
  await mountUpdates('/updates?tab=policies');
  assert.equal(tabBtn('Candidates').getAttribute('aria-selected'), 'true');
  assert.doesNotMatch(bodyText(), /Update Policies/);
});

test('tabs: clicking updates the URL, arrow keys cycle, unknown tab values fall back', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  const { router } = await mountUpdates('/updates?tab=nonsense');
  assert.equal(tabBtn('Candidates').getAttribute('aria-selected'), 'true');
  await click(tabBtn('Policies'));
  assert.equal(router.currentRoute.value.query.tab, 'policies');
  assert.match(bodyText(), /Update Policies/);
  const list = q('[role="tablist"]');
  await key(list, 'ArrowRight');
  assert.equal(router.currentRoute.value.query.tab, 'approvals');
  await key(list, 'ArrowRight');
  assert.equal(router.currentRoute.value.query.tab, 'runs');
  await key(list, 'ArrowRight');
  assert.equal(router.currentRoute.value.query.tab, 'candidates', 'wraps');
  await key(list, 'ArrowLeft');
  assert.equal(router.currentRoute.value.query.tab, 'runs');
  assert.equal(tabBtn('History & Rollback').getAttribute('aria-selected'), 'true');
});

test('loading and empty states, and filters on the candidate list', async () => {
  signIn(ADMIN);
  const g = gate();
  let first = true;
  h.mockApi(routes({
    'GET /api/updates/candidates': async () => {
      if (first) { first = false; await g.wait(); }
      return { body: [cand(), cand({ subject: 'cache', image: 'redis:7', status: 'pinned', update_available: false })] };
    },
  }));
  h.mount(ConfirmDialog);
  await h.mountWithRouter(UpdatesView, {}, [], '/updates');
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading update candidates/);
  await g.open();
  assert.match(bodyText(), /2 candidates/);
  await setValue(q('input[aria-label="Filter candidates"]'), 'redis');
  assert.match(bodyText(), /1 candidate(?!s)/);
  assert.match(bodyText(), /cache/);
  await setValue(q('input[aria-label="Filter candidates"]'), 'zzz');
  assert.match(bodyText(), /No update candidates match the active filter/);
  await setValue(q('input[aria-label="Filter candidates"]'), '');
  await setValue(q('select[aria-label="Filter status"]'), 'available');
  assert.match(bodyText(), /1 candidate(?!s)/);
  assert.doesNotMatch(bodyText(), /redis:7/);
});

test('no candidates at all shows the first-run hint', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/updates/candidates': { body: [] } }));
  await mountUpdates();
  assert.match(bodyText(), /No update candidates have been recorded yet/);
});

test('load failures (403, 500, offline) show an alert; Refresh recovers', async () => {
  signIn(ADMIN);
  let mode = 403;
  const api = h.mockApi(routes({
    'GET /api/updates/candidates': () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: [cand()] } : { status: mode, body: { error: mode === 403 ? 'Forbidden' : 'registry store down' } }),
  }));
  await mountUpdates();
  assert.match(q('[role="alert"]').textContent, /Forbidden/);
  mode = 500;
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /registry store down/);
  mode = 'net';
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Refresh'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /nginx:1.27/);
  assert.ok(api.calls.length >= 20);
});

test('a runs failure is reported when candidates succeed', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/updates/runs': { status: 500, body: { error: 'runs unavailable' } } }));
  await mountUpdates();
  assert.match(q('[role="alert"]').textContent, /runs unavailable/);
});

test('Check Updates posts {remote:true}, toasts the count, reloads, and cannot be double submitted', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ 'POST /api/updates/check': async () => { await g.wait(); return { body: { updates_available: 3 } }; } }));
  await mountUpdates();
  await click(buttonByText('Check Updates'));
  assert.equal(buttonByText('Checking registries…').disabled, true);
  await click(buttonByText('Checking registries…'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/updates/check').length, 1);
  assert.deepEqual(api.callsTo('POST', '/api/updates/check')[0].json, { remote: true });
  assert.equal(sharedState.toast.title, 'Update check complete');
  assert.equal(sharedState.toast.message, '3 update(s) available.');
  assert.equal(sharedState.toast.type, 'warning');
  assert.equal(api.callsTo('GET', '/api/updates/candidates').length, 2);
});

test('Check Updates with nothing new, and with failures (4xx, offline)', async () => {
  signIn(ADMIN);
  let res = { body: { updates_available: 0 } };
  const api = h.mockApi(routes({ 'POST /api/updates/check': () => res }));
  await mountUpdates();
  await click(buttonByText('Check Updates'));
  assert.equal(sharedState.toast.message, 'All checked containers are up to date.');
  assert.equal(sharedState.toast.type, 'success');
  const loads = api.callsTo('GET', '/api/updates/candidates').length;
  res = { status: 429, body: { error: 'Checked recently' } };
  await click(buttonByText('Check Updates'));
  assert.equal(sharedState.toast.title, 'Check failed');
  assert.equal(sharedState.toast.message, 'Checked recently');
  res = { networkError: true };
  await click(buttonByText('Check Updates'));
  assert.match(sharedState.toast.message, /unreachable/);
  assert.equal(api.callsTo('GET', '/api/updates/candidates').length, loads, 'failed checks do not reload');
});

test('apply is hidden without start permission and shown to operators with it', async () => {
  signIn(READER);
  h.mockApi(routes());
  await mountUpdates();
  assert.equal(buttonByText(/Dry run/), undefined);
  assert.ok(buttonByText('Request approval'), 'anyone may request an approval');
  await h.done();

  signIn(OPERATOR);
  h.mockApi(routes());
  await mountUpdates('/updates', { envStartPermission: true });
  assert.ok(buttonByText(/Dry run/));
  await h.done();

  signIn(OPERATOR);
  h.mockApi(routes());
  await mountUpdates('/updates', { envStartPermission: false });
  assert.equal(buttonByText(/Dry run/), undefined, 'the server-wide start toggle is off');
});

test('Dry run & Apply: dry-run first, shows the plan and checks; Cancel sends no apply', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'POST /api/updates/apply': { body: { plan: 'Pull nginx and recreate web', findings: [{ severity: 'warn', message: 'Short downtime' }], run: { status: 'dry_run' } } },
  }));
  await mountUpdates();
  await click(buttonByText(/Dry run/));
  assert.ok(applyDialog());
  assert.deepEqual(api.callsTo('POST', '/api/updates/apply')[0].json, { subject: 'web', digest: 'sha256:bbbbbbbbbbbb2222', dry_run: true });
  const text = applyDialog().textContent.replace(/\s+/g, ' ');
  assert.match(text, /Confirm Update: web/);
  assert.match(text, /Pull nginx and recreate web/);
  assert.match(text, /Short downtime/);
  assert.match(text, /Override vulnerability gate blocks \(admin\)/);
  await click(within(applyDialog(), 'Cancel'));
  assert.equal(applyDialog(), null);
  await click(buttonByText(/Dry run/));
  await key(applyDialog(), 'Escape');
  assert.equal(applyDialog(), null);
  assert.equal(api.callsTo('POST', '/api/updates/apply').filter((c) => !c.json.dry_run).length, 0);
});

test('confirming applies once with dry_run=false, toasts, closes and reloads', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({
    'POST /api/updates/apply': async (req) => {
      if (req.json.dry_run) return { body: { plan: 'p', findings: [], run: { status: 'dry_run' } } };
      await g.wait();
      return { body: { status: 'succeeded', message: 'web updated' } };
    },
  }));
  await mountUpdates();
  await click(buttonByText(/Dry run/));
  await click(within(applyDialog(), 'Confirm Update'));
  assert.equal(within(applyDialog(), /Updating/).disabled, true);
  assert.equal(within(applyDialog(), 'Cancel').disabled, true);
  await click(within(applyDialog(), /Updating/));
  await key(applyDialog(), 'Escape');
  assert.ok(applyDialog(), 'cannot be dismissed while applying');
  await g.open();
  const applies = api.callsTo('POST', '/api/updates/apply').filter((c) => !c.json.dry_run);
  assert.equal(applies.length, 1);
  assert.deepEqual(applies[0].json, { subject: 'web', digest: 'sha256:bbbbbbbbbbbb2222', dry_run: false, force: false, ignore_gate: false });
  assert.equal(applyDialog(), null);
  assert.equal(sharedState.toast.title, 'Update applied');
  assert.equal(sharedState.toast.message, 'web updated');
  assert.equal(api.callsTo('GET', '/api/updates/candidates').length, 2);
});

test('an automatic rollback is reported as a warning', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'POST /api/updates/apply': (req) => (req.json.dry_run ? { body: { plan: 'p', findings: [] } } : { body: { status: 'rolled_back', message: 'unhealthy, restored' } }),
  }));
  await mountUpdates();
  await click(buttonByText(/Dry run/));
  await click(within(applyDialog(), 'Confirm Update'));
  assert.equal(sharedState.toast.title, 'Update rolled back');
  assert.equal(sharedState.toast.type, 'warning');
});

test('the ignore-gate checkbox is sent; a blocked dry run can be overridden with force', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'POST /api/updates/apply': (req) => (req.json.dry_run
      ? { status: 409, body: { plan: 'p', findings: [{ severity: 'block', message: 'Policy: no majors', overridable: true }], run: { status: 'blocked', message: 'Blocked by policy' } } }
      : { body: { status: 'succeeded', message: 'forced' } }),
  }));
  await mountUpdates();
  await click(buttonByText(/Dry run/));
  assert.match(q('.up-callout.bad').textContent, /Blocked by policy/);
  assert.match(applyDialog().textContent, /Policy: no majors/);
  await setChecked(q('input[type="checkbox"]', applyDialog()), true);
  await click(within(applyDialog(), /Override & Apply/));
  const real = api.callsTo('POST', '/api/updates/apply').find((c) => !c.json.dry_run);
  assert.equal(real.json.force, true);
  assert.equal(real.json.ignore_gate, true);
  assert.equal(applyDialog(), null);
});

test('a non-overridable block shows no override button', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'POST /api/updates/apply': { status: 409, body: { plan: '', findings: [{ severity: 'block', message: 'Hard stop' }], run: { status: 'blocked', message: 'No' } } } }));
  await mountUpdates();
  await click(buttonByText(/Dry run/));
  assert.equal(within(applyDialog(), /Override & Apply/), undefined);
});

test('apply failures: a 409 with findings enables override; 403 and offline show the error and keep the dialog', async () => {
  signIn(ADMIN);
  let mode = 'conflict';
  h.mockApi(routes({
    'POST /api/updates/apply': (req) => {
      if (req.json.dry_run) return { body: { plan: 'p', findings: [] } };
      if (mode === 'conflict') return { status: 409, body: { error: 'Gate changed', findings: [{ severity: 'block', message: 'New CVE', overridable: true }] } };
      if (mode === 'forbidden') return { status: 403, body: { error: 'Not allowed' } };
      return { networkError: true };
    },
  }));
  await mountUpdates();
  await click(buttonByText(/Dry run/));
  await click(within(applyDialog(), 'Confirm Update'));
  assert.match(q('.up-callout.bad').textContent, /Gate changed/);
  assert.match(applyDialog().textContent, /New CVE/);
  assert.ok(within(applyDialog(), /Override & Apply/));
  mode = 'forbidden';
  await click(within(applyDialog(), 'Confirm Update'));
  assert.match(q('.up-callout.bad').textContent, /Not allowed/);
  mode = 'net';
  await click(within(applyDialog(), 'Confirm Update'));
  assert.match(q('.up-callout.bad').textContent, /unreachable/);
  assert.ok(applyDialog());
  assert.equal(within(applyDialog(), 'Confirm Update').disabled, false);
});

test('closing the dialog while the dry run is pending ignores its late answer', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ 'POST /api/updates/apply': async () => { await g.wait(); return { body: { plan: 'late plan', findings: [] } }; } }));
  await mountUpdates();
  await click(buttonByText(/Dry run/));
  assert.match(q('[role="status"]').textContent, /Running dry-run preflight/);
  assert.equal(within(applyDialog(), 'Confirm Update').disabled, true, 'cannot confirm before the dry run finished');
  await click(within(applyDialog(), 'Cancel'));
  await g.open();
  assert.equal(applyDialog(), null);
  assert.doesNotMatch(bodyText(), /late plan/);
});

test('Request approval posts the subject; failures toast; hidden when already pending or up to date', async () => {
  signIn(ADMIN);
  let res = { body: {} };
  const api = h.mockApi(routes({
    'GET /api/updates/candidates': { body: [cand(), cand({ subject: 'queued', status: 'pending_approval' }), cand({ subject: 'db', update_available: false, status: 'up_to_date' })] },
    'POST /api/updates/approvals': () => res,
  }));
  await mountUpdates();
  assert.equal(qa('button').filter((b) => b.textContent.trim() === 'Request approval').length, 1);
  await click(buttonByText('Request approval'));
  assert.deepEqual(api.callsTo('POST', '/api/updates/approvals')[0].json, { subject: 'web' });
  assert.equal(sharedState.toast.title, 'Approval requested');
  assert.equal(api.callsTo('GET', '/api/updates/candidates').length, 2);
  res = { status: 409, body: { error: 'Already pending' } };
  await click(buttonByText('Request approval'));
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'Already pending');
});

test('while a request is in flight every action button is disabled (no concurrent double submit)', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ 'POST /api/updates/approvals': async () => { await g.wait(); return { body: {} }; } }));
  await mountUpdates();
  await click(buttonByText('Request approval'));
  assert.equal(buttonByText('Requesting…').disabled, true);
  assert.equal(buttonByText(/Dry run/).disabled, true);
  await click(buttonByText('Requesting…'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/updates/approvals').length, 1);
});

test('approvals tab: counts, self-approval is blocked, other admins can approve after confirming', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/updates/approvals': { body: [approval({ id: 8, requested_by_id: 1, subject: 'mine' }), approval({ id: 9, requested_by_id: 99, subject: 'theirs' }), approval({ id: 10, status: 'denied', decided_by: 'root', decision_note: 'too risky', subject: 'old' })] },
    'POST /api/updates/approvals/:id/approve': { body: {} },
  }));
  await mountUpdates('/updates?tab=approvals');
  const rows = qa('tbody tr');
  assert.equal(rows.length, 3);
  const approveBtn = (row) => within(row, /Approve & Apply/);
  assert.equal(approveBtn(rows[0]).disabled, true);
  assert.match(approveBtn(rows[0]).title, /different administrator/);
  assert.equal(approveBtn(rows[1]).disabled, false);
  assert.match(rows[2].textContent, /too risky/);
  assert.match(rows[2].textContent, /by root/);
  assert.match(rows[1].textContent, /bob/);

  await click(approveBtn(rows[1]));
  assert.match(confirmText(), /Approve and apply update\?/);
  assert.match(confirmText(), /recreates theirs now/);
  await confirmCancel();
  assert.equal(api.callsTo('POST', '/api/updates/approvals/9/approve').length, 0, 'cancel sends nothing');

  await click(approveBtn(qa('tbody tr')[1]));
  await confirmAccept();
  assert.deepEqual(api.callsTo('POST', '/api/updates/approvals/9/approve')[0].json, {});
  assert.equal(sharedState.toast.title, 'Approved');
  assert.equal(confirmEl(), null);
});

test('approve failure and deny flow (confirm, body note, failure)', async () => {
  signIn(ADMIN);
  let approveRes = { status: 409, body: { error: 'Image changed again' } };
  let denyRes = { body: {} };
  const api = h.mockApi(routes({
    'POST /api/updates/approvals/:id/approve': () => approveRes,
    'POST /api/updates/approvals/:id/deny': () => denyRes,
  }));
  await mountUpdates('/updates?tab=approvals');
  await click(within(document.body, /Approve & Apply/));
  await confirmAccept();
  assert.equal(sharedState.toast.title, 'Approval failed');
  assert.equal(sharedState.toast.message, 'Image changed again');

  await click(buttonByText('Deny'));
  assert.match(confirmText(), /Deny update\?/);
  await confirmCancel();
  assert.equal(api.callsTo('POST', '/api/updates/approvals/8/deny').length, 0);
  await click(buttonByText('Deny'));
  await confirmAccept();
  assert.deepEqual(api.callsTo('POST', '/api/updates/approvals/8/deny')[0].json, { note: 'Denied via Updates UI' });
  assert.equal(sharedState.toast.title, 'Denied');
  denyRes = { status: 403, body: { error: 'Nope' } };
  await click(buttonByText('Deny'));
  await confirmAccept();
  assert.equal(sharedState.toast.message, 'Nope');
});

test('approvals empty state', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/updates/approvals': { body: [] } }));
  await mountUpdates('/updates?tab=approvals');
  assert.match(bodyText(), /No update approvals are queued/);
});

test('policies tab: table, New Policy validation (negative) and create payload', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/updates/policies': { status: 201, body: {} } }));
  await mountUpdates('/updates?tab=policies');
  const row = qa('tbody tr')[0].textContent.replace(/\s+/g, ' ');
  assert.match(row, /container/);
  assert.match(row, /web/);
  assert.match(row, /Auto/);
  assert.match(row, /Anytime/);
  assert.match(row, /24h/);
  assert.match(row, /Lock minor/);
  assert.match(row, /Required/);

  await click(buttonByText('New Policy'));
  assert.ok(policyDialog());
  assert.match(policyDialog().textContent, /New Update Policy/);
  assert.deepEqual(qa('option', q('#up-maint-windows')).map((o) => o.value), ['Nightly']);
  await click(within(policyDialog(), 'Save Policy'));
  assert.match(q('.up-callout.bad').textContent, /Enter a subject/);
  await setValue(q('#up-pol-subject'), 'api');
  await setValue(q('#up-pol-cooldown'), '');
  await click(within(policyDialog(), 'Save Policy'));
  assert.match(q('.up-callout.bad').textContent, /Cooldown must be a whole number of hours from 0 to 720/);
  await setValue(q('#up-pol-cooldown'), '1000');
  await click(within(policyDialog(), 'Save Policy'));
  assert.match(q('.up-callout.bad').textContent, /Cooldown must be/);
  await setValue(q('#up-pol-cooldown'), '12');
  await setValue(q('#up-pol-health'), '2');
  await click(within(policyDialog(), 'Save Policy'));
  assert.match(q('.up-callout.bad').textContent, /Health timeout must be a whole number of seconds from 5 to 600/);
  assert.equal(api.callsTo('POST', '/api/updates/policies').length, 0);

  await setValue(q('#up-pol-subject'), '  api  ');
  await setValue(q('#up-pol-health'), '90');
  await setValue(q('#up-pol-mode'), 'approval');
  await setValue(q('#up-pol-scope'), 'stack');
  await setValue(q('#up-pol-pin'), 'major-lock');
  await setValue(q('#up-pol-window'), 'Nightly');
  await setChecked(q('input[type="checkbox"]', policyDialog()), true);
  await click(within(policyDialog(), 'Save Policy'));
  assert.deepEqual(api.callsTo('POST', '/api/updates/policies')[0].json, {
    scope: 'stack', subject: 'api', mode: 'approval', window: 'Nightly', cooldown_hours: 12, pin: 'major-lock', require_scan: true, health_timeout_seconds: 90,
  });
  assert.equal(policyDialog(), null);
  assert.equal(sharedState.toast.title, 'Saved');
  assert.equal(api.callsTo('GET', '/api/updates/policies').length, 2);
});

test('edit policy PUTs to its id; server errors stay in the dialog; saving is single-flight; Escape closes', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'bad';
  const api = h.mockApi(routes({
    'PUT /api/updates/policies/:id': async () => {
      if (mode === 'bad') return { status: 400, body: { error: 'invalid window expression' } };
      await g.wait();
      return { body: {} };
    },
  }));
  await mountUpdates('/updates?tab=policies');
  await click(buttonByText('Edit'));
  assert.match(policyDialog().textContent, /Edit Update Policy/);
  assert.equal(q('#up-pol-subject').value, 'web');
  assert.equal(q('#up-pol-pin').value, 'minor');
  await click(within(policyDialog(), 'Save Policy'));
  assert.match(q('.up-callout.bad').textContent, /invalid window expression/);
  assert.equal(api.callsTo('PUT', '/api/updates/policies/3')[0].json.subject, 'web');
  mode = 'ok';
  await click(within(policyDialog(), 'Save Policy'));
  assert.equal(within(policyDialog(), 'Saving…').disabled, true);
  await click(within(policyDialog(), 'Saving…'));
  await key(policyDialog(), 'Escape');
  assert.ok(policyDialog(), 'cannot be dismissed while saving');
  await g.open();
  assert.equal(api.callsTo('PUT', '/api/updates/policies/3').length, 2);
  assert.equal(policyDialog(), null);

  await click(buttonByText('Edit'));
  await key(policyDialog(), 'Escape');
  assert.equal(policyDialog(), null);
  await click(buttonByText('Edit'));
  await click(within(policyDialog(), 'Cancel'));
  assert.equal(policyDialog(), null);
});

test('delete policy asks for confirmation; cancel sends nothing; confirm issues DELETE; failure toasts', async () => {
  signIn(ADMIN);
  let res = { status: 204 };
  const api = h.mockApi(routes({ 'DELETE /api/updates/policies/:id': () => res }));
  await mountUpdates('/updates?tab=policies');
  await click(buttonByText('Delete'));
  assert.match(confirmText(), /Delete update policy\?/);
  assert.match(confirmText(), /container:web/);
  await confirmCancel();
  assert.equal(api.callsTo('DELETE', '/api/updates/policies/3').length, 0);
  await click(buttonByText('Delete'));
  await confirmAccept();
  assert.equal(api.callsTo('DELETE', '/api/updates/policies/3').length, 1);
  assert.equal(sharedState.toast.title, 'Deleted');
  res = { status: 403, body: { error: 'Policy is locked' } };
  await click(buttonByText('Delete'));
  await confirmAccept();
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'Policy is locked');
});

test('empty policy list for admins', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/updates/policies': { body: [] } }));
  await mountUpdates('/updates?tab=policies');
  assert.match(bodyText(), /No explicit policies configured yet/);
});

test('runs tab: history rows, rollback needs confirmation, posts run_id, and is hidden without permission', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/updates/runs': { body: [run(), run({ id: 12, can_rollback: false, rolled_back_by_run_id: 13, status: 'failed', actor_name: '' }), run({ id: 14, can_rollback: false })] },
    'POST /api/updates/rollback': { body: { message: 'web restored to previous image' } },
  }));
  await mountUpdates('/updates?tab=runs');
  const rows = qa('tbody tr');
  assert.equal(rows.length, 3);
  assert.match(rows[0].textContent, /4\.2 s/);
  assert.match(rows[0].textContent, /111111111111 → 222222222222/);
  assert.match(rows[1].textContent, /Rolled back \(#13\)/);
  assert.match(rows[1].textContent, /system/);
  assert.equal(qa('button').filter((b) => b.textContent.trim() === 'Rollback').length, 1);

  await click(buttonByText('Rollback'));
  assert.match(confirmText(), /Roll back this update\?/);
  assert.match(confirmText(), /111111111111/);
  await confirmCancel();
  assert.equal(api.callsTo('POST', '/api/updates/rollback').length, 0);
  await click(buttonByText('Rollback'));
  await confirmAccept();
  assert.deepEqual(api.callsTo('POST', '/api/updates/rollback')[0].json, { run_id: 11 });
  assert.equal(sharedState.toast.title, 'Rolled back');
  assert.equal(sharedState.toast.message, 'web restored to previous image');
  await h.done();

  signIn(READER);
  h.mockApi(routes());
  await mountUpdates('/updates?tab=runs');
  assert.equal(buttonByText('Rollback'), undefined, 'rollback needs start permission');
});

test('rollback failure toasts the server error and sends one request', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/updates/rollback': { status: 409, body: { error: 'Already rolled back' } } }));
  await mountUpdates('/updates?tab=runs');
  await click(buttonByText('Rollback'));
  await confirmAccept();
  assert.equal(sharedState.toast.title, 'Rollback failed');
  assert.equal(sharedState.toast.message, 'Already rolled back');
  assert.equal(api.callsTo('POST', '/api/updates/rollback').length, 1);
});

test('no runs yet', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/updates/runs': { body: [] } }));
  await mountUpdates('/updates?tab=runs');
  assert.match(bodyText(), /No update runs have been recorded yet/);
});

test('a slow older load cannot overwrite a newer one, and nothing is applied after unmount', async () => {
  signIn(ADMIN);
  const slow = gate();
  let n = 0;
  h.mockApi(routes({
    'POST /api/updates/check': { body: { updates_available: 0 } },
    'GET /api/updates/candidates': async () => {
      n += 1;
      if (n === 1) { await slow.wait(); return { body: [cand({ subject: 'STALE-one' })] }; }
      return { body: [cand({ subject: 'FRESH-one' })] };
    },
  }));
  h.mount(ConfirmDialog);
  const { wrapper } = await h.mountWithRouter(UpdatesView, {}, [], '/updates');
  await flush();
  await click(buttonByText('Check Updates'));
  assert.match(bodyText(), /FRESH-one/);
  await slow.open();
  assert.match(bodyText(), /FRESH-one/);
  assert.doesNotMatch(bodyText(), /STALE-one/);
  wrapper.unmount();
});
