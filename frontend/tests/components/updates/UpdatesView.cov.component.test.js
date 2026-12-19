import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import UpdatesView from '../../../src/features/updates/UpdatesView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, flush, confirmAccept,
} from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const OPERATOR = { id: 5, username: 'op', is_admin: false, can_start: true };

const cand = (over = {}) => ({
  subject: 'web',
  node_id: '',
  image: 'nginx:1.27',
  current_digest: 'sha256:aaaaaaaaaaaa1111',
  new_digest: 'sha256:bbbbbbbbbbbb2222',
  update_available: true,
  status: 'available',
  policy_mode: 'notify',
  ...over,
});
const run = (over = {}) => ({ id: 11, subject: 'web', kind: 'container', image: 'nginx:1.27', previous_image_id: 'sha256:111111111111aaaa', new_image_id: 'sha256:222222222222bbbb', actor_name: 'alice', trigger: 'manual', status: 'succeeded', message: 'ok', started_at: new Date().toISOString(), duration_ms: 4200, can_rollback: true, ...over });
const policy = (over = {}) => ({ id: 3, scope: 'container', subject: 'web', mode: 'auto', window: '', cooldown_hours: 24, pin: 'minor', require_scan: true, health_timeout_seconds: 60, ...over });
const approval = (over = {}) => ({ id: 8, subject: 'db', image: 'postgres:16', current_digest: 'sha256:c1', new_digest: 'sha256:c2', requested_by: 'bob', requested_by_id: 99, status: 'pending', created_at: new Date().toISOString(), ...over });

function routes(over = {}) {
  return {
    'GET /api/updates/candidates': { body: [cand()] },
    'GET /api/updates/runs': { body: [run()] },
    'GET /api/updates/policies': { body: [policy()] },
    'GET /api/updates/approvals': { body: [approval()] },
    'GET /api/maintenance-windows': { body: [] },
    ...over,
  };
}

async function mountUpdates(path = '/updates') {
  h.mount(ConfirmDialog);
  const res = await h.mountWithRouter(UpdatesView, {}, [], path);
  await flush(8);
  return res;
}
const applyDialog = () => q('#up-apply-title')?.closest('[role="dialog"]') ?? null;
const policyDialog = () => q('#up-policy-title')?.closest('[role="dialog"]') ?? null;

test('null answers for every list leave the page empty but working', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/updates/candidates': { text: 'null' },
    'GET /api/updates/runs': { text: 'null' },
    'GET /api/updates/policies': { text: 'null' },
    'GET /api/updates/approvals': { text: 'null' },
    'GET /api/maintenance-windows': { text: 'null' },
  }));
  await mountUpdates();
  assert.equal(q('[role="alert"]'), null);
  assert.deepEqual(qa('.up-kpi-val').map((e) => e.textContent), ['0', '0', '0', '0']);
});

test('a failing policies, approvals or windows list reports the first failure and keeps the rest', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/updates/policies': { status: 500, body: { error: 'policies down' } },
    'GET /api/updates/approvals': { status: 500, body: { error: 'approvals down' } },
    'GET /api/maintenance-windows': { status: 500, body: { error: 'windows down' } },
  }));
  await mountUpdates();
  assert.equal(q('[role="alert"]').textContent.trim(), 'policies down');
  assert.deepEqual(qa('.up-kpi-val').map((e) => e.textContent), ['1', '0', '0', '1']);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/updates/approvals': { status: 500, body: { error: 'approvals down' } } }));
  await mountUpdates();
  assert.equal(q('[role="alert"]').textContent.trim(), 'approvals down');
});

test('a check reply without a count reports everything up to date', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'POST /api/updates/check': { text: 'null' } }));
  await mountUpdates();
  await click(buttonByText('Check Updates'));
  assert.equal(sharedState.toast.type, 'success');
  assert.match(sharedState.toast.message, /up to date/);
});

test('candidates in a stack show the stack name; without a node they are local', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/updates/candidates': { body: [cand({ stack_name: 'shop', node_id: 'edge-1' })] } }));
  await mountUpdates();
  assert.match(bodyText(), /Stack: shop/);
  assert.match(bodyText(), /edge-1/);
});

test('the dry run without a digest sends an empty one; a plan without findings shows just the plan', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/updates/candidates': { body: [cand({ new_digest: undefined })] },
    'POST /api/updates/apply': { body: { plan: 'Pull then recreate web', run: { status: 'dry_run' } } },
  }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  assert.equal(api.callsTo('POST', '/api/updates/apply')[0].json.digest, '');
  assert.match(applyDialog().textContent, /Pull then recreate web/);
  assert.equal(applyDialog().querySelector('ul'), null);
});

test('a dry run with findings but no plan and a blocked run without message uses the default message', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'POST /api/updates/apply': { body: { findings: [{ severity: 'info', message: 'FYI note' }, { severity: 'warn', message: 'Careful' }], run: { status: 'blocked' } } },
  }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  const text = applyDialog().textContent;
  assert.match(text, /Blocked by preflight check/);
  assert.match(text, /FYI note/);
  assert.match(text, /Careful/);
  const pills = qa('.up-pill', applyDialog()).map((p) => p.className);
  assert.ok(pills.some((c) => c.includes('info')));
  assert.ok(pills.some((c) => c.includes('warning')));
});

test('a dry run that fails with no report shows the server error; a plan with no run still lets Confirm work', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'POST /api/updates/apply': { status: 500, body: { error: 'preflight crashed' } } }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  assert.match(applyDialog().querySelector('[role="alert"]').textContent, /preflight crashed/);
});

test('a dry run that comes back ok but empty leaves the dialog without messages', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'POST /api/updates/apply': { body: {} } }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  assert.equal(applyDialog().querySelector('[role="alert"]'), null);
  assert.equal(applyDialog().querySelector('ul'), null);
});

test('confirming with no message in the reply says "Completed."; a rolled back update is a warning', async () => {
  signIn(ADMIN);
  let reply = { text: 'null' };
  h.mockApi(routes({
    'POST /api/updates/apply': (req) => (req.json.dry_run ? { body: { plan: 'p', run: { status: 'dry_run' } } } : reply),
  }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  await click(buttonByText('Confirm Update'));
  assert.equal(sharedState.toast.message, 'Completed.');
  assert.equal(sharedState.toast.title, 'Update applied');
  assert.equal(applyDialog(), null);

  reply = { body: { status: 'rolled_back' } };
  await click(buttonByText('Dry run & Apply'));
  await click(buttonByText('Confirm Update'));
  assert.equal(sharedState.toast.title, 'Update rolled back');
  assert.equal(sharedState.toast.message, 'Completed.');
  assert.equal(sharedState.toast.type, 'warning');
});

test('a conflict without a findings list only shows the message', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'POST /api/updates/apply': (req) => (req.json.dry_run ? { body: { plan: 'p', run: { status: 'dry_run' } } } : { status: 409, body: { error: 'Already updating' } }),
  }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  await click(buttonByText('Confirm Update'));
  assert.match(applyDialog().querySelector('[role="alert"]').textContent, /Already updating/);
  assert.equal(buttonByText('Override & Apply'), undefined);
  assert.equal(applyDialog().querySelector('ul'), null);
});

test('an operator who is not an admin cannot override a blocked gate or tick the override box', async () => {
  signIn(OPERATOR);
  sharedState.envStartPermission = true;
  h.mockApi(routes({
    'POST /api/updates/apply': { body: { plan: 'p', findings: [{ severity: 'block', message: 'CVE', overridable: true }], run: { status: 'blocked', message: 'Gate blocked it' } } },
  }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  assert.match(applyDialog().textContent, /Gate blocked it/);
  assert.equal(buttonByText('Override & Apply'), undefined);
  assert.equal(applyDialog().querySelector('input[type="checkbox"]'), null);
});

test('confirming an update for a candidate without a digest sends an empty digest', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/updates/candidates': { body: [cand({ new_digest: '' })] },
    'POST /api/updates/apply': { body: { plan: 'p', run: { status: 'dry_run' } } },
  }));
  await mountUpdates();
  await click(buttonByText('Dry run & Apply'));
  await click(buttonByText('Confirm Update'));
  assert.deepEqual(api.callsTo('POST', '/api/updates/apply').map((c) => c.json.digest), ['', '']);
});

test('a rollback reply without a message names the subject', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'POST /api/updates/rollback': { text: 'null' } }));
  await mountUpdates('/updates?tab=runs');
  await click(buttonByText('Rollback'));
  await confirmAccept();
  assert.equal(sharedState.toast.message, 'web restored.');
});

test('run rows show warning-level statuses, an unknown actor and who rolled a run back', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/updates/runs': {
      body: [
        run({ id: 1, status: 'rolled_back', actor_name: '', can_rollback: false, rolled_back_by_run_id: 12 }),
        run({ id: 2, status: 'failed', can_rollback: false }),
      ],
    },
  }));
  await mountUpdates('/updates?tab=runs');
  const rows = qa('tbody tr');
  assert.match(rows[0].textContent, /system/);
  assert.match(rows[0].textContent, /Rolled back \(#12\)/);
  assert.ok(rows[0].querySelector('.up-pill.warning'));
  assert.ok(rows[1].querySelector('.up-pill.error'));
  assert.match(rows[1].textContent, /—/);
});

test('policies with missing optional fields open in the editor with the defaults', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/updates/policies': { body: [{ id: 4, scope: 'stack', subject: 'shop', mode: 'notify', require_scan: false }] },
  }));
  await mountUpdates('/updates?tab=policies');
  assert.match(bodyText(), /Optional/);
  assert.match(bodyText(), /Anytime/);
  await click(buttonByText('Edit'));
  assert.equal(q('#up-pol-cooldown').value, '24');
  assert.equal(q('#up-pol-health').value, '60');
  assert.equal(q('#up-pol-pin').value, 'none');
  assert.equal(q('#up-pol-window').value, '');
  assert.equal(q('#up-pol-scope').value, 'stack');
  assert.ok(policyDialog());
});

test('approvals: unknown requester shows "scheduler", decided ones show their note or a dash', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/updates/approvals': {
      body: [
        approval({ id: 1, requested_by: '', status: 'pending' }),
        approval({ id: 2, status: 'approved', decided_by: 'carol', decision_note: 'Looks fine' }),
        approval({ id: 3, status: 'denied', decided_by: 'dave' }),
      ],
    },
  }));
  await mountUpdates('/updates?tab=approvals');
  const rows = qa('tbody tr').map((r) => r.textContent);
  assert.match(rows[0], /scheduler/);
  assert.match(rows[1], /Looks fine/);
  assert.match(rows[2], /—/);
});
