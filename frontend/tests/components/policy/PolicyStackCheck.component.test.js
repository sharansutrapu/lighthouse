import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { reactive } from 'vue';
import { mockApi } from '../../helpers/mockApi.js';
import PolicyStackCheck from '../../../src/features/policy/PolicyStackCheck.vue';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const stack = (over = {}) => ({ id: 1, name: 'shop', compose_content: 'services:\n  web:\n    image: nginx\n', env_content: 'A=1', ...over });
const denied = {
  decision: 'deny',
  profile: 'safe',
  violations: [{ rule_id: 'no-latest', effect: 'deny', message: 'Image uses :latest', workload: 'web', remediation: 'Pin a version' }],
  warnings: [{ rule_id: 'no-health', effect: 'warn', message: 'No healthcheck' }],
  approval_triggers: [],
};
const needsApproval = { decision: 'require_approval', profile: 'balanced', violations: [], warnings: [], approval_required: true, approval_triggers: [{ rule_id: 'prod-delete', effect: 'require_approval', message: 'Prod changes need approval' }] };

async function mountCheck(props) {
  signIn({ id: 1, username: 'dev', is_admin: false, can_start: true });
  const mounted = await mountWithRouter(PolicyStackCheck, { props, path: '/', routes: [{ path: '/approvals', component: { render: () => null } }] });
  wrapper = mounted.wrapper;
  return mounted;
}

test('the check button is disabled without a stack or without compose content', async () => {
  await mountCheck({ stack: null });
  assert.equal(buttonByText(wrapper, 'Check Policy').disabled, true);
  await wrapper.setProps({ stack: stack({ compose_content: '' }) });
  assert.equal(buttonByText(wrapper, 'Check Policy').disabled, true);
  await wrapper.setProps({ stack: stack() });
  assert.equal(buttonByText(wrapper, 'Check Policy').disabled, false);
});

test('Check Policy posts the stack to /api/policy/simulate and renders decision, profile and findings', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: denied } });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/policy/simulate')[0].json, {
    stack_name: 'shop',
    compose_content: 'services:\n  web:\n    image: nginx\n',
    env_content: 'A=1',
  });
  assert.match(wrapper.text(), /Blocked by 1 policy rule \(\+1 warning\)/);
  assert.match(wrapper.text(), /profile: safe/);
  const findings = $$(wrapper, '.pol-finding');
  assert.equal(findings.length, 2);
  assert.match(findings[0].textContent, /\[web\] Image uses :latest/);
  assert.match(findings[0].textContent, /\(no-latest\)/);
  assert.match(findings[0].textContent, /Remediation: Pin a version/);
  assert.ok(findings[0].querySelector('.badge-error'));
  assert.ok(findings[1].querySelector('.badge-warning'));
  assert.equal(buttonByText(wrapper, 'Re-check Policy').disabled, false);
  assert.equal(buttonByText(wrapper, 'Request Approval for Deploy'), undefined, 'no approval button unless one is required');
});

test('an allowed stack shows the passing summary and no findings list', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: { decision: 'allow', profile: 'balanced', violations: [], warnings: [], approval_triggers: [] } } });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.match(wrapper.text(), /Allowed .* passes all active policy rules/);
  assert.equal($(wrapper, '.pol-findings'), null);
  assert.ok($(wrapper, '.badge-success'));
});

test('errors (403, 500, network) are shown instead of a verdict', async () => {
  for (const reply of [
    { status: 403, body: { error: 'You may not simulate policy' } },
    { status: 500, body: { error: 'engine failure' } },
    { networkError: true },
  ]) {
    api = mockApi({ 'POST /api/policy/simulate': reply });
    await mountCheck({ stack: stack() });
    buttonByText(wrapper, 'Check Policy').click();
    await flush();
    assert.ok($(wrapper, '[role="alert"]'));
    assert.equal($(wrapper, '.pol-findings'), null);
    assert.equal(buttonByText(wrapper, 'Check Policy').disabled, false);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('the button is disabled while checking, so the check cannot be sent twice', async () => {
  const gate = deferred();
  api = mockApi({ 'POST /api/policy/simulate': async () => { await gate.promise; return { body: denied }; } });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush(1);
  const busy = buttonByText(wrapper, 'Checking');
  assert.equal(busy.disabled, true);
  busy.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/policy/simulate').length, 1);
});

test('editing the compose file (or switching stacks) discards the old verdict and any in-flight answer', async () => {
  const gate = deferred();
  let hold = false;
  api = mockApi({ 'POST /api/policy/simulate': async () => { if (hold) await gate.promise; return { body: denied }; } });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.match(wrapper.text(), /Blocked by/);

  await wrapper.setProps({ stack: stack({ compose_content: 'services: {}' }) });
  assert.doesNotMatch(wrapper.text(), /Blocked by/);

  hold = true;
  buttonByText(wrapper, 'Check Policy').click();
  await flush(1);
  await wrapper.setProps({ stack: stack({ id: 2, name: 'other' }) });
  gate.release();
  await flush();
  assert.doesNotMatch(wrapper.text(), /Blocked by/, 'a late answer for the previous stack is dropped');
  assert.equal(buttonByText(wrapper, 'Check Policy').disabled, false);
});

test('Request Approval posts the stack and reason, then links to the approvals page', async () => {
  api = mockApi({
    'POST /api/policy/simulate': { body: needsApproval },
    'POST /api/approvals/request': { status: 201, body: { id: 42 } },
  });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval for Deploy').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/approvals/request')[0].json, {
    stack_name: 'shop',
    compose_content: 'services:\n  web:\n    image: nginx\n',
    env_content: 'A=1',
    reason: 'Deploy stack shop',
  });
  assert.match(wrapper.text(), /Approval request #42 created/);
  assert.equal($(wrapper, 'a[href="/approvals"]').textContent, 'view approvals');
});

test('a failed approval request shows the error and keeps the verdict and button; double clicks send once', async () => {
  const gate = deferred();
  api = mockApi({
    'POST /api/policy/simulate': { body: needsApproval },
    'POST /api/approvals/request': async () => { await gate.promise; return { status: 409, body: { error: 'A request is already pending' } }; },
  });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  const button = buttonByText(wrapper, 'Request Approval for Deploy');
  button.click();
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Requesting').disabled, true);
  buttonByText(wrapper, 'Requesting').click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/approvals/request').length, 1);
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'A request is already pending');
  assert.match(wrapper.text(), /Requires approval/);
  assert.doesNotMatch(wrapper.text(), /created/);
});

test('switching stacks clears the earlier approval id', async () => {
  api = mockApi({
    'POST /api/policy/simulate': { body: needsApproval },
    'POST /api/approvals/request': { body: { id: 7 } },
  });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval for Deploy').click();
  await flush();
  assert.match(wrapper.text(), /#7/);
  await wrapper.setProps({ stack: stack({ id: 2 }) });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.doesNotMatch(wrapper.text(), /#7/);
});

test('reactive stack objects updated in place are noticed too', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: denied } });
  const live = reactive(stack());
  await mountCheck({ stack: live });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.match(wrapper.text(), /Blocked by/);
  live.env_content = 'A=2';
  await flush();
  assert.doesNotMatch(wrapper.text(), /Blocked by/);
});
