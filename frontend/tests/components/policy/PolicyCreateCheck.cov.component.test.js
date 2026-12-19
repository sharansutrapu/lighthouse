import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { reactive } from 'vue';
import { mockApi } from '../../helpers/mockApi.js';
import PolicyCreateCheck from '../../../src/features/policy/PolicyCreateCheck.vue';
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

const makeForm = (over = {}) => reactive({ name: 'web', image: 'nginx:1.27', ports: [], env: [], volumes: [], ...over });

async function mountCheck(form) {
  signIn({ id: 1, username: 'dev', is_admin: false, can_start: true });
  const mounted = await mountWithRouter(PolicyCreateCheck, { props: { form }, routes: [{ path: '/approvals', component: { render: () => null } }] });
  wrapper = mounted.wrapper;
}

test('an allow verdict without any finding lists nothing and offers no approval', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: { decision: 'allow' } } });
  await mountCheck(makeForm());
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.equal($(wrapper, '.pol-findings'), null);
  assert.match($(wrapper, '[aria-live="polite"]').textContent, /allow/);
  assert.equal(buttonByText(wrapper, 'Request Approval'), undefined);
});

test('a finding without remediation shows only its message', async () => {
  api = mockApi({
    'POST /api/policy/simulate': { body: { decision: 'warn', warnings: [{ rule_id: 'w', effect: 'warn', message: 'No healthcheck' }] } },
  });
  await mountCheck(makeForm());
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.equal($$(wrapper, '.pol-finding').length, 1);
  assert.equal($(wrapper, '.pol-remediation'), null);
});

test('a network failure while requesting approval keeps the verdict and shows the error', async () => {
  api = mockApi({
    'POST /api/policy/simulate': { body: { decision: 'require_approval', approval_required: true, approval_triggers: [{ rule_id: 'p', effect: 'require_approval', message: 'Prod' }] } },
    'POST /api/approvals/request': { networkError: true },
  });
  const form = makeForm();
  await mountCheck(form);
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval').click();
  await flush();
  assert.match($(wrapper, '[role="alert"]').textContent, /unreachable/);
  assert.ok(buttonByText(wrapper, 'Request Approval'));
  assert.equal(form.approval_id, undefined);
});

test('a retry after a failed approval request clears the error', async () => {
  let fail = true;
  api = mockApi({
    'POST /api/policy/simulate': { body: { decision: 'require_approval', approval_required: true } },
    'POST /api/approvals/request': () => (fail ? { status: 500, body: { error: 'try later' } } : { status: 201, body: { id: 4 } }),
  });
  await mountCheck(makeForm());
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'try later');
  fail = false;
  buttonByText(wrapper, 'Request Approval').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.match(wrapper.text(), /Approval #4 requested/);
});
