import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { reactive } from 'vue';
import { mockApi } from '../../helpers/mockApi.js';
import PolicyCreateCheck from '../../../src/features/policy/PolicyCreateCheck.vue';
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

const makeForm = (over = {}) => reactive({
  name: ' web ',
  image: 'nginx:1.27',
  command: '',
  ports: [{ host: '8080', container: '80', proto: 'tcp' }, { host: '', container: '' }],
  env: [{ key: 'A', val: '1' }, { key: '', val: 'ignored' }],
  volumes: [{ host: '/data', container: '/var/data', mode: 'ro' }],
  network: 'bridge',
  restart_policy: 'always',
  memory_mb: '256',
  cpu_shares: '',
  ...over,
});
const denied = {
  decision: 'deny',
  violations: [{ rule_id: 'no-priv', effect: 'deny', message: 'Privileged containers are blocked', remediation: 'Drop --privileged' }],
  warnings: [],
  approval_triggers: [],
};
const needsApproval = { decision: 'require_approval', violations: [], warnings: [{ rule_id: 'w', effect: 'warn', message: 'Heads up' }], approval_required: true, approval_triggers: [{ rule_id: 'prod', effect: 'require_approval', message: 'Prod needs approval' }] };

async function mountCheck(form) {
  signIn({ id: 1, username: 'dev', is_admin: false, can_start: true });
  const mounted = await mountWithRouter(PolicyCreateCheck, { props: { form }, path: '/', routes: [{ path: '/approvals', component: { render: () => null } }] });
  wrapper = mounted.wrapper;
  return mounted;
}

test('the check button needs an image', async () => {
  const form = makeForm({ image: '   ' });
  await mountCheck(form);
  assert.equal(buttonByText(wrapper, 'Check Policy').disabled, true);
  form.image = 'redis:7';
  await flush();
  assert.equal(buttonByText(wrapper, 'Check Policy').disabled, false);
});

test('checking posts the container definition as a simulation payload and shows the verdict', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: denied } });
  await mountCheck(makeForm());
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/policy/simulate')[0].json, {
    create_request: {
      name: 'web',
      image: 'nginx:1.27',
      command: '',
      ports: ['8080:80/tcp'],
      env: ['A=1'],
      volumes: ['/data:/var/data:ro'],
      network: 'bridge',
      restart_policy: 'always',
      memory_mb: 256,
      cpu_shares: 0,
    },
  });
  assert.match(wrapper.text(), /Blocked by 1 policy rule\./);
  assert.match(wrapper.text(), /Privileged containers are blocked/);
  assert.match(wrapper.text(), /Drop --privileged/);
  assert.equal(buttonByText(wrapper, 'Re-check').disabled, false);
});

test('violations, approval triggers and warnings are all listed, with no approval button for plain denials', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: needsApproval } });
  await mountCheck(makeForm());
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.deepEqual($$(wrapper, '.pol-finding strong').map((s) => s.textContent), ['Prod needs approval', 'Heads up']);
  wrapper.unmount();
  api.restore();
  api = mockApi({ 'POST /api/policy/simulate': { body: denied } });
  await mountCheck(makeForm());
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.equal(buttonByText(wrapper, 'Request Approval'), undefined);
});

test('errors (401, 403, 500, network) are displayed and no verdict is shown', async () => {
  for (const reply of [
    { status: 401, body: { error: 'Authentication required' } },
    { status: 403, body: { error: 'Not allowed to simulate' } },
    { status: 500, body: { error: 'simulation failed' } },
    { networkError: true },
  ]) {
    api = mockApi({ 'POST /api/policy/simulate': reply });
    await mountCheck(makeForm());
    buttonByText(wrapper, 'Check Policy').click();
    await flush();
    assert.ok($(wrapper, '[role="alert"]').textContent.trim());
    assert.equal($(wrapper, '.pol-row'), null);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('while checking the button is disabled and a second click sends nothing', async () => {
  const gate = deferred();
  api = mockApi({ 'POST /api/policy/simulate': async () => { await gate.promise; return { body: denied }; } });
  await mountCheck(makeForm());
  buttonByText(wrapper, 'Check Policy').click();
  await flush(1);
  const busy = buttonByText(wrapper, 'Checking');
  assert.equal(busy.disabled, true);
  busy.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/policy/simulate').length, 1);
});

test('changing the form clears the verdict and ignores a slower in-flight answer', async () => {
  const gate = deferred();
  let hold = false;
  api = mockApi({ 'POST /api/policy/simulate': async () => { if (hold) await gate.promise; return { body: denied }; } });
  const form = makeForm();
  await mountCheck(form);
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  assert.match(wrapper.text(), /Blocked by/);
  form.memory_mb = '512';
  await flush();
  assert.doesNotMatch(wrapper.text(), /Blocked by/);
  assert.ok(buttonByText(wrapper, 'Check Policy'), 'the label goes back from Re-check');

  hold = true;
  buttonByText(wrapper, 'Check Policy').click();
  await flush(1);
  form.image = 'nginx:1.28';
  await flush();
  gate.release();
  await flush();
  assert.doesNotMatch(wrapper.text(), /Blocked by/);
  assert.equal(buttonByText(wrapper, 'Check Policy').disabled, false);
});

test('Request Approval posts the create request with a reason, shows the id and stores it on the form', async () => {
  api = mockApi({
    'POST /api/policy/simulate': { body: needsApproval },
    'POST /api/approvals/request': { status: 201, body: { id: 9 } },
  });
  const form = makeForm();
  await mountCheck(form);
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval').click();
  await flush();
  const body = api.callsTo('POST', '/api/approvals/request')[0].json;
  assert.equal(body.reason, 'Create container web');
  assert.equal(body.create_request.image, 'nginx:1.27');
  assert.match(wrapper.text(), /Approval #9 requested/);
  assert.equal($(wrapper, 'a[href="/approvals"]').textContent, 'Approvals');
  assert.equal(form.approval_id, 9);
});

test('the reason falls back to the image when the container has no name', async () => {
  api = mockApi({ 'POST /api/policy/simulate': { body: needsApproval }, 'POST /api/approvals/request': { body: { id: 1 } } });
  await mountCheck(makeForm({ name: '' }));
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/approvals/request')[0].json.reason, 'Create container nginx:1.27');
});

test('a failed approval request shows the error, sends once, and leaves the form without an approval id', async () => {
  const gate = deferred();
  api = mockApi({
    'POST /api/policy/simulate': { body: needsApproval },
    'POST /api/approvals/request': async () => { await gate.promise; return { status: 403, body: { error: 'Requests are disabled' } }; },
  });
  const form = makeForm();
  await mountCheck(form);
  buttonByText(wrapper, 'Check Policy').click();
  await flush();
  buttonByText(wrapper, 'Request Approval').click();
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Requesting').disabled, true);
  buttonByText(wrapper, 'Requesting').click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/approvals/request').length, 1);
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'Requests are disabled');
  assert.equal(form.approval_id, undefined);
  assert.doesNotMatch(wrapper.text(), /requested/);
});
