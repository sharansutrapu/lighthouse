import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import PolicyStackCheck from '../../../src/features/policy/PolicyStackCheck.vue';
import { $, $$, buttonByText, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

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

async function mountCheck(props) {
  signIn({ id: 1, username: 'dev', is_admin: false, can_start: true });
  const mounted = await mountWithRouter(PolicyStackCheck, { props, routes: [{ path: '/approvals', component: { render: () => null } }] });
  wrapper = mounted.wrapper;
}

test('a verdict with no findings lists nothing and a finding without workload or remediation is plain', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: { decision: 'allow', profile: 'safe' } } });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.equal($(wrapper, '.pol-findings'), null);
  assert.match(wrapper.text(), /profile: safe/);
  assert.equal(buttonByText(wrapper, 'Request Approval for Deploy'), undefined);

  api.restore();
  api = mockApi({ 'POST /api/policy/simulate': { body: { decision: 'warn', profile: 'safe', warnings: [{ rule_id: 'w', effect: 'warn', message: 'Plain' }] } } });
  buttonByText(wrapper, 'Re-check Policy').click();
  await flush();
  const strong = $(wrapper, '.pol-finding strong');
  assert.equal(strong.textContent, 'Plain');
  assert.equal($(wrapper, '.pol-remediation'), null);
});

test('a stack without env content asks for approval with an empty env and a deploy reason', async () => {
  api = mockApi({
    'POST /api/policy/simulate': { body: { decision: 'require_approval', approval_required: true, profile: 'p' } },
    'POST /api/approvals/request': { status: 201, body: { id: 12 } },
  });
  await mountCheck({ stack: { id: 2, name: 'api', compose_content: 'services: {}' } });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval for Deploy').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/approvals/request')[0].json, {
    stack_name: 'api',
    compose_content: 'services: {}',
    env_content: '',
    reason: 'Deploy stack api',
  });
  assert.match(wrapper.text(), /Approval request #12 created/);
  assert.equal($(wrapper, 'a[href="/approvals"]').textContent, 'view approvals');
});

test('a failed approval request can be retried and the retry clears the error', async () => {
  let fail = true;
  api = mockApi({
    'POST /api/policy/simulate': { body: { decision: 'require_approval', approval_required: true, profile: 'p' } },
    'POST /api/approvals/request': () => (fail ? { networkError: true } : { body: { id: 3 } }),
  });
  await mountCheck({ stack: stack() });
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval for Deploy').click();
  await flush();
  assert.match($(wrapper, '[role="alert"]').textContent, /unreachable/);
  assert.equal($$(wrapper, '.pol-state-error').length, 1);
  fail = false;
  buttonByText(wrapper, 'Request Approval for Deploy').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.match(wrapper.text(), /#3 created/);
});
