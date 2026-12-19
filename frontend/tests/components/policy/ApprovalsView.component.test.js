import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import ApprovalsView from '../../../src/features/policy/ApprovalsView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const iso = (offset = 0) => new Date(Date.now() + offset).toISOString();
const approvals = () => [
  { id: 1, resource: 'container web', kind: 'create', requester_user_id: 5, requester_name: 'carol', reason: 'launch web', status: 'pending', created_at: iso(-120_000), owner_team_id: 10 },
  { id: 2, resource: 'stack shop', op_id: 'stack.deploy', requester_user_id: 1, requester_name: 'admin', reason: 'deploy shop', status: 'pending', created_at: iso(-60_000) },
  { id: 3, resource: 'container old', kind: 'delete', requester_user_id: 5, requester_name: 'carol', reason: 'cleanup', status: 'approved', decided_by_name: 'admin', created_at: iso(-3_600_000) },
];
const grants = () => [
  { id: 11, user_id: 5, username: 'carol', scope: 'all-policy', reason: 'INC-42', duration_minutes: 60, status: 'pending' },
  { id: 12, user_id: 1, username: 'admin', scope: 'rule.a', reason: 'INC-43', duration_minutes: 30, status: 'active', expires_at: iso(1_800_000) },
  { id: 13, user_id: 6, username: 'dave', scope: 'all-policy', reason: 'INC-44', duration_minutes: 15, status: 'expired' },
];

function routes(over = {}) {
  return {
    'GET /api/approvals': { body: approvals() },
    'GET /api/break-glass': { body: grants() },
    'GET /api/policy/config': { body: { team_approvers: false } },
    ...over,
  };
}

const admin = { id: 1, username: 'admin', is_admin: true };
const carol = { id: 5, username: 'carol', is_admin: false, team_id: 10 };

async function mountView(user = admin) {
  signIn(user);
  const mounted = await mountWithRouter(ApprovalsView, { path: '/approvals' });
  wrapper = mounted.wrapper;
  return mounted;
}

const rowFor = (text) => $$(wrapper, 'tbody tr').find((r) => r.textContent.includes(text));
const tab = (id) => $(wrapper, `#appr-tab-${id}`);

test('loads approvals, break-glass requests and policy config, and starts on the pending tab', async () => {
  api = mockApi(routes());
  await mountView();
  for (const path of ['/api/approvals', '/api/break-glass', '/api/policy/config']) assert.equal(api.callsTo('GET', path).length, 1, path);
  assert.equal(tab('pending').getAttribute('aria-selected'), 'true');
  const rows = $$(wrapper, 'tbody tr');
  assert.equal(rows.length, 2, 'only pending requests');
  assert.match(rows[0].textContent, /#1/);
  assert.match(rows[0].textContent, /container web/);
  assert.match(rows[0].textContent, /carol/);
  assert.match(rows[0].textContent, /launch web/);
  assert.match(rows[0].textContent, /2m ago/);
  assert.match(rowFor('stack shop').textContent, /stack\.deploy/, 'op id preferred over kind');
});

test('shows a loading state, then an empty state when there are no requests', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/approvals': async () => { await gate.promise; return { body: [] }; } }));
  await mountView();
  assert.match($(wrapper, '[role="status"]').textContent, /Loading approvals/);
  assert.equal(buttonByText(wrapper, 'Loading').disabled, true);
  gate.release();
  await flush();
  assert.match(wrapper.text(), /No approval requests in this view/);
  assert.equal(buttonByText(wrapper, 'Refresh').disabled, false);
});

test('tabs filter: My Requests shows only the current user\'s, History shows decided ones', async () => {
  api = mockApi(routes());
  await mountView(carol);
  tab('mine').click();
  await flush();
  assert.deepEqual($$(wrapper, 'tbody tr').map((r) => r.textContent.match(/#(\d+)/)[1]), ['1', '3']);
  tab('history').click();
  await flush();
  const rows = $$(wrapper, 'tbody tr');
  assert.equal(rows.length, 1);
  assert.match(rows[0].textContent, /approved/);
  assert.match(rows[0].textContent, /by admin/);
});

test('arrow keys move between tabs and wrap around', async () => {
  api = mockApi(routes());
  await mountView();
  const list = $(wrapper, '[role="tablist"]');
  const press = (key) => list.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
  press('ArrowRight');
  await flush();
  assert.equal(tab('mine').getAttribute('aria-selected'), 'true');
  assert.equal(document.activeElement.id, 'appr-tab-mine');
  press('ArrowLeft');
  press('ArrowLeft');
  await flush();
  assert.equal(tab('break-glass').getAttribute('aria-selected'), 'true');
  assert.equal(tab('break-glass').tabIndex, 0);
  assert.equal(tab('pending').tabIndex, -1);
});

test('permissions: admins can decide others\' requests but not their own; plain users get no buttons', async () => {
  api = mockApi(routes());
  await mountView(admin);
  assert.ok(buttonByText(rowFor('container web'), 'Approve'));
  assert.ok(buttonByText(rowFor('container web'), 'Deny'));
  assert.equal(buttonByText(rowFor('stack shop'), 'Approve'), undefined, 'cannot approve own request');
  assert.match(rowFor('stack shop').textContent, /Awaiting peer approval/);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes());
  await mountView({ id: 7, username: 'eve', is_admin: false, team_id: 99 });
  assert.equal($$(wrapper, 'tbody button').length, 0);
  assert.doesNotMatch(wrapper.text(), /Awaiting peer approval/);
});

test('team approvers: a teammate may approve only when the policy allows it', async () => {
  api = mockApi(routes({ 'GET /api/policy/config': { body: { team_approvers: true } } }));
  await mountView({ id: 8, username: 'tina', is_admin: false, team_id: 10 });
  assert.ok(buttonByText(rowFor('container web'), 'Approve'), 'owning-team member');
  assert.equal(buttonByText(rowFor('stack shop'), 'Approve'), undefined, 'request without an owning team');
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/policy/config': { body: { team_approvers: false } } }));
  await mountView({ id: 8, username: 'tina', is_admin: false, team_id: 10 });
  assert.equal(buttonByText(rowFor('container web'), 'Approve'), undefined);
});

test('approving needs a second click; Cancel sends nothing; Confirm posts, toasts and reloads', async () => {
  api = mockApi(routes({ 'POST /api/approvals/:id/approve': { body: { status: 'approved' } } }));
  await mountView();
  buttonByText(rowFor('container web'), 'Approve').click();
  await flush();
  assert.ok(buttonByText(rowFor('container web'), 'Confirm approve'));
  buttonByText(rowFor('container web'), 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
  assert.ok(buttonByText(rowFor('container web'), 'Approve'));

  buttonByText(rowFor('container web'), 'Approve').click();
  await flush();
  buttonByText(rowFor('container web'), 'Confirm approve').click();
  await flush();
  const [call] = api.callsTo('POST', '/api/approvals/1/approve');
  assert.deepEqual(call.json, {});
  assert.equal(sharedState.toast.title, 'Approved');
  assert.equal(sharedState.toast.message, 'Approval #1 approved');
  assert.equal(api.callsTo('GET', '/api/approvals').length, 2, 'reloaded');
});

test('denying uses the deny endpoint after confirmation', async () => {
  api = mockApi(routes({ 'POST /api/approvals/:id/deny': { body: { status: 'denied' } } }));
  await mountView();
  buttonByText(rowFor('container web'), 'Deny').click();
  await flush();
  buttonByText(rowFor('container web'), 'Confirm deny').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/approvals/1/deny').length, 1);
  assert.equal(sharedState.toast.title, 'Denied');
});

test('only one decision runs at a time: buttons are disabled and a second confirm sends nothing', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/approvals/:id/approve': async () => { await gate.promise; return { body: { status: 'approved' } }; } }));
  await mountView();
  buttonByText(rowFor('container web'), 'Approve').click();
  await flush();
  const confirm = buttonByText(rowFor('container web'), 'Confirm approve');
  confirm.click();
  await flush(1);
  const working = buttonByText(rowFor('container web'), 'Working');
  assert.equal(working.disabled, true);
  assert.equal(buttonByText(rowFor('container web'), 'Cancel').disabled, true);
  working.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/approvals/1/approve').length, 1);
});

test('a rejected decision (403, 409, network) shows an error toast and reloads the list', async () => {
  for (const reply of [
    { status: 403, body: { error: 'You cannot approve this' } },
    { status: 409, body: { error: 'Already decided' } },
    { networkError: true },
  ]) {
    api = mockApi(routes({ 'POST /api/approvals/:id/approve': reply }));
    await mountView();
    buttonByText(rowFor('container web'), 'Approve').click();
    await flush();
    buttonByText(rowFor('container web'), 'Confirm approve').click();
    await flush();
    assert.equal(sharedState.toast.title, 'Action Failed');
    assert.equal(sharedState.toast.type, 'error');
    assert.equal(api.callsTo('GET', '/api/approvals').length, 2);
    assert.ok(buttonByText(rowFor('container web'), 'Approve'), 'confirmation closed');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('switching tabs cancels a pending confirmation', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(rowFor('container web'), 'Approve').click();
  await flush();
  tab('history').click();
  await flush();
  tab('pending').click();
  await flush();
  assert.equal(buttonByText(rowFor('container web'), 'Confirm approve'), undefined);
  assert.ok(buttonByText(rowFor('container web'), 'Approve'));
});

test('a failed list request is shown but data that did load is still displayed', async () => {
  api = mockApi(routes({ 'GET /api/break-glass': { status: 500, body: { error: 'break-glass store down' } } }));
  await mountView();
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'break-glass store down');
  assert.equal($$(wrapper, 'tbody tr').length, 2);
});

test('401 and network failures while loading are shown as errors', async () => {
  for (const reply of [{ status: 401, body: { error: 'Authentication required' } }, { networkError: true }]) {
    api = mockApi(routes({ 'GET /api/approvals': reply }));
    await mountView();
    assert.ok($(wrapper, '[role="alert"]').textContent.trim());
    assert.match(wrapper.text(), /No approval requests in this view/);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('Refresh reloads everything', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/approvals').length, 2);
  assert.equal(api.callsTo('GET', '/api/break-glass').length, 2);
});

test('unmounting while loading ignores the late answer', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/approvals': async () => { await gate.promise; return { body: approvals() }; } }));
  await mountView();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
});

// ---- break-glass -----------------------------------------------------------

async function openBreakGlass(user = admin) {
  await mountView(user);
  tab('break-glass').click();
  await flush();
}
const bg = {
  scope: () => $(wrapper, '#bg-scope'),
  duration: () => $(wrapper, '#bg-duration'),
  reason: () => $(wrapper, '#bg-reason'),
  error: () => $(wrapper, 'form [role="alert"]')?.textContent.trim(),
};

test('the break-glass form starts with all-policy for 60 minutes', async () => {
  api = mockApi(routes());
  await openBreakGlass();
  assert.equal(bg.scope().value, 'all-policy');
  assert.equal(bg.duration().value, '60');
  assert.equal(bg.reason().value, '');
});

test('break-glass validation: scope, reason and duration are each required and checked', async () => {
  api = mockApi(routes());
  await openBreakGlass();
  submit($(wrapper, 'form'));
  await flush();
  assert.match(bg.error(), /justification reason is required/);

  setValue(bg.reason(), 'INC-1');
  setValue(bg.scope(), '  ');
  submit($(wrapper, 'form'));
  await flush();
  assert.match(bg.error(), /Scope is required/);

  setValue(bg.scope(), 'all-policy');
  for (const bad of ['0', '481', '1.5', '']) {
    setValue(bg.duration(), bad);
    submit($(wrapper, 'form'));
    await flush();
    assert.match(bg.error(), /between 1 and 480/, `duration "${bad}"`);
  }
  assert.equal(api.callsTo('POST', '/api/break-glass/request').length, 0);

  setValue(bg.duration(), '480');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(api.callsTo('POST', '/api/break-glass/request').length, 1, '480 is the allowed maximum');
});

test('a valid request posts trimmed values, clears the reason, toasts and reloads', async () => {
  api = mockApi(routes({ 'POST /api/break-glass/request': { status: 201, body: { id: 77 } } }));
  await openBreakGlass();
  setValue(bg.scope(), ' rule.a, rule.b ');
  setValue(bg.duration(), '45');
  setValue(bg.reason(), '  Incident #42  ');
  submit($(wrapper, 'form'));
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/break-glass/request')[0].json, { scope: 'rule.a, rule.b', reason: 'Incident #42', duration_minutes: 45 });
  assert.equal(sharedState.toast.message, 'Break-glass request #77 submitted');
  assert.equal(bg.reason().value, '');
  assert.equal(api.callsTo('GET', '/api/break-glass').length, 2);
});

test('break-glass request errors (403, 422, network) are shown on the form and the text is kept', async () => {
  for (const reply of [
    { status: 403, body: { error: 'Break-glass is disabled' } },
    { status: 422, body: { error: 'Unknown rule id' } },
    { networkError: true },
  ]) {
    api = mockApi(routes({ 'POST /api/break-glass/request': reply }));
    await openBreakGlass();
    setValue(bg.reason(), 'INC-9');
    submit($(wrapper, 'form'));
    await flush();
    assert.ok(bg.error());
    assert.equal(bg.reason().value, 'INC-9');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('submitting twice while the request runs sends it once', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/break-glass/request': async () => { await gate.promise; return { body: { id: 1 } }; } }));
  await openBreakGlass();
  setValue(bg.reason(), 'INC-9');
  submit($(wrapper, 'form'));
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Submitting').disabled, true);
  submit($(wrapper, 'form'));
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/break-glass/request').length, 1);
});

test('break-glass table: statuses, expiry, and the actions each person is allowed', async () => {
  api = mockApi(routes());
  await openBreakGlass(admin);
  assert.equal($$(wrapper, 'tbody tr').length, 3);
  const pending = rowFor('INC-42');
  assert.ok(buttonByText(pending, 'Grant'), 'admin can grant carol\'s request');
  assert.ok(buttonByText(pending, 'Deny'));
  assert.ok(buttonByText(pending, 'Revoke'));
  const own = rowFor('INC-43');
  assert.match(own.textContent, /expires/);
  assert.equal(buttonByText(own, 'Grant'), undefined);
  assert.ok(buttonByText(own, 'Revoke'));
  assert.equal($$(rowFor('INC-44'), 'button').length, 0, 'expired grants have no actions');
  assert.match(rowFor('INC-44').textContent, /15 min/);
});

test('a non-admin can only revoke their own request and never grant or deny', async () => {
  api = mockApi(routes());
  await openBreakGlass(carol);
  const mine = rowFor('INC-42');
  assert.equal(buttonByText(mine, 'Grant'), undefined);
  assert.equal(buttonByText(mine, 'Deny'), undefined);
  assert.ok(buttonByText(mine, 'Revoke'));
  assert.equal($$(rowFor('INC-43'), 'button').length, 0, 'someone else\'s grant');
});

test('grant, deny and revoke each confirm first and call their own endpoint', async () => {
  api = mockApi(routes({
    'POST /api/break-glass/:id/grant': { body: {} },
    'POST /api/break-glass/:id/deny': { body: {} },
    'POST /api/break-glass/:id/revoke': { body: {} },
  }));
  await openBreakGlass(admin);

  buttonByText(rowFor('INC-42'), 'Grant').click();
  await flush();
  buttonByText(rowFor('INC-42'), 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0, 'cancel sends nothing');

  const run = async (label, action, expectedToast) => {
    buttonByText(rowFor('INC-42'), label).click();
    await flush();
    buttonByText(rowFor('INC-42'), `Confirm ${action}`).click();
    await flush();
    assert.equal(api.callsTo('POST', `/api/break-glass/11/${action}`).length, 1);
    assert.equal(sharedState.toast.title, expectedToast);
  };
  await run('Grant', 'grant', 'Granted');
  await run('Deny', 'deny', 'Denied');
  await run('Revoke', 'revoke', 'Revoked');
  assert.equal(sharedState.toast.message, 'Break-glass #11 revoked');
  assert.equal(api.callsTo('GET', '/api/break-glass').length, 4, 'reloaded after each action');
});

test('a failed grant shows an error toast and a double click cannot send it twice', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/break-glass/:id/grant': async () => { await gate.promise; return { status: 403, body: { error: 'Four-eyes rule' } }; } }));
  await openBreakGlass(admin);
  buttonByText(rowFor('INC-42'), 'Grant').click();
  await flush();
  buttonByText(rowFor('INC-42'), 'Confirm grant').click();
  await flush(1);
  const working = buttonByText(rowFor('INC-42'), 'Working');
  assert.equal(working.disabled, true);
  working.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/break-glass/11/grant').length, 1);
  assert.equal(sharedState.toast.title, 'Failed');
  assert.equal(sharedState.toast.message, 'Four-eyes rule');
});

test('break-glass empty state', async () => {
  api = mockApi(routes({ 'GET /api/break-glass': { body: [] } }));
  await openBreakGlass();
  assert.match(wrapper.text(), /No break-glass requests or grants/);
  assert.ok($(wrapper, 'form'), 'the request form is always available');
});
