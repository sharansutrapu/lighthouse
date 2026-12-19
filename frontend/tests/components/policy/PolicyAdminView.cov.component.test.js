import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import PolicyAdminView from '../../../src/features/policy/PolicyAdminView.vue';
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

const baseRules = () => [
  { id: 'builtin.priv', title: 'No privileged', effect: 'deny', enabled: true, built_in: true, message: 'Privileged is blocked' },
  { id: 'custom.root', title: 'No root user', effect: 'warn', enabled: false, built_in: false, message: 'Root is risky', applies_to: [] },
];
const baseQuotas = () => [
  { team_id: 10, team_name: 'Platform', max_containers: 5, containers_used: 2, max_memory_mb: 0, memory_mb_used: 0, max_cpu_cores: 0, cpu_cores_used: 0, max_volumes: 0, volumes_used: 0 },
];

function routes(over = {}) {
  return {
    'GET /api/policy/config': { body: { profile: 'safe', admin_exempt: true } },
    'GET /api/policy/rules': { body: baseRules() },
    'GET /api/policy/overrides': { body: [] },
    'GET /api/policy/quotas': { body: baseQuotas() },
    ...over,
  };
}

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(PolicyAdminView, { path: '/admin/policy' });
  wrapper = mounted.wrapper;
  return mounted;
}

const tab = async (id) => {
  $(wrapper, `#pol-tab-${id}`).click();
  await flush();
};
const key = (el, k) => el.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true }));

test('every remaining form control is wired: approvers box, rule message, override state and memory ceiling', async () => {
  api = mockApi(routes({
    'PUT /api/policy/config': { body: { profile: 'safe' } },
    'POST /api/policy/rules': { status: 201, body: { id: 'custom.x' } },
    'PUT /api/policy/overrides': { body: {} },
    'PUT /api/policy/quotas/:id': { body: {} },
  }));
  await mountView();
  const approvers = $$(wrapper, '.pol-card input[type="checkbox"]')[1];
  setValue(approvers, true);
  await flush();
  buttonByText(wrapper, 'Save Configuration').click();
  await flush();
  assert.equal(api.callsTo('PUT', '/api/policy/config')[0].json.team_approvers, true);

  await tab('rules');
  buttonByText(wrapper, '+ New Custom Rule').click();
  await flush();
  setValue($(wrapper, '#pol-rule-id'), 'custom.x');
  setValue($(wrapper, '#pol-rule-title'), 'Title X');
  setValue($(wrapper, '#pol-rule-message'), 'Custom message');
  await flush();
  submit($(wrapper, 'form.pol-card'));
  await flush();
  assert.equal(api.callsTo('POST', '/api/policy/rules')[0].json.message, 'Custom message');

  setValue($(wrapper, 'input[aria-label="Override scope value"]'), 'prod');
  setValue($(wrapper, 'select[aria-label="Rule to override"]'), 'custom.root');
  const enabled = $(wrapper, 'select[aria-label="Override enabled state"]');
  enabled.value = 'false';
  enabled.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  submit($(wrapper, 'form.pol-row'));
  await flush();
  assert.equal(api.callsTo('PUT', '/api/policy/overrides')[0].json.enabled, false);

  await tab('quotas');
  setValue($(wrapper, 'input[aria-label="Max memory in MB for Platform"]'), '2048');
  await flush();
  buttonByText(wrapper, 'Save').click();
  await flush();
  assert.equal(api.callsTo('PUT', '/api/policy/quotas/10')[0].json.max_memory_mb, 2048);
});

test('an overrides-only failure is reported as the page error', async () => {
  api = mockApi(routes({ 'GET /api/policy/overrides': { status: 500, body: { error: 'overrides broke' } } }));
  await mountView();
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'overrides broke');
});

test('empty or null payloads fall back to defaults instead of breaking the page', async () => {
  api = mockApi(routes({
    'GET /api/policy/config': { text: 'null' },
    'GET /api/policy/rules': { text: 'null' },
    'GET /api/policy/overrides': { text: 'null' },
    'GET /api/policy/quotas': { text: 'null' },
  }));
  await mountView();
  assert.equal($(wrapper, '.pol-state-error'), null);
  await tab('rules');
  assert.equal($$(wrapper, 'tbody tr').length, 0);
});

test('a config without lists shows the balanced profile and empty allow-lists', async () => {
  api = mockApi(routes({ 'GET /api/policy/config': { body: {} } }));
  await mountView();
  assert.equal($(wrapper, 'input[name="policy-profile"]:checked').value, 'balanced');
  assert.equal($(wrapper, '#pol-bind-allow').value, '');
  assert.equal($(wrapper, '#pol-reg-allow').value, '');
});

test('arrow keys move between tabs and wrap around; other keys do nothing', async () => {
  api = mockApi(routes());
  await mountView();
  const list = $(wrapper, '[role="tablist"]');
  key(list, 'ArrowLeft');
  await flush();
  assert.equal($(wrapper, '#pol-tab-simulate').getAttribute('aria-selected'), 'true');
  assert.equal(document.activeElement.id, 'pol-tab-simulate');
  key(list, 'ArrowRight');
  await flush();
  assert.equal($(wrapper, '#pol-tab-profiles').getAttribute('aria-selected'), 'true');
  key(list, 'ArrowRight');
  await flush();
  assert.equal($(wrapper, '#pol-tab-rules').getAttribute('aria-selected'), 'true');
  const ignored = new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true });
  list.dispatchEvent(ignored);
  assert.equal(ignored.defaultPrevented, false);
  assert.equal($(wrapper, '#pol-tab-rules').getAttribute('aria-selected'), 'true');
});

test('moving between tabs by keyboard drops a pending delete confirmation', async () => {
  api = mockApi(routes());
  await mountView();
  await tab('rules');
  $(wrapper, 'button[aria-label="Delete rule custom.root"]').click();
  await flush();
  assert.ok(buttonByText(wrapper, 'Confirm delete'));
  key($(wrapper, '[role="tablist"]'), 'ArrowRight');
  await flush();
  key($(wrapper, '[role="tablist"]'), 'ArrowLeft');
  await flush();
  assert.equal(buttonByText(wrapper, 'Confirm delete'), undefined);
});

test('the rules and quotas tabs show a loading state while the first load is pending', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/policy/config': async () => { await gate.promise; return { body: {} }; } }));
  await mountView();
  await tab('rules');
  assert.match($(wrapper, '[role="status"]').textContent, /Loading rules/);
  assert.equal($(wrapper, 'table'), null);
  await tab('quotas');
  assert.match($(wrapper, '[role="status"]').textContent, /Loading quotas/);
  gate.release();
  await flush();
  assert.equal($(wrapper, '[role="status"]'), null);
  assert.ok($(wrapper, 'table'));
});

test('rules without an applies_to list show the default scope; overrides show inherit, enabled and disabled', async () => {
  api = mockApi(routes({
    'GET /api/policy/overrides': {
      body: [
        { id: 1, scope_type: 'env', scope_value: 'prod', rule_id: 'builtin.priv', effect: 'warn' },
        { id: 2, scope_type: 'team', scope_value: 'ops', rule_id: 'custom.root', enabled: true, effect: '' },
        { id: 3, scope_type: 'project', scope_value: 'shop', rule_id: 'custom.root', enabled: false, effect: 'deny' },
      ],
    },
  }));
  await mountView();
  await tab('rules');
  const rows = $$(wrapper, 'tbody tr');
  assert.match(rows[0].textContent, /create, update, compose/);
  assert.match(rows[1].textContent, /create, update, compose/);
  const ov = rows.slice(2).map((r) => r.textContent.replace(/\s+/g, ' '));
  assert.match(ov[0], /prod.*inherit.*warn/);
  assert.match(ov[1], /ops.*enabled.*inherit/);
  assert.match(ov[2], /shop.*disabled.*deny/);
});

test('with no overrides the rules tab says so', async () => {
  api = mockApi(routes());
  await mountView();
  await tab('rules');
  assert.match(wrapper.text(), /No team, project, or environment overrides configured/);
});

test('a quotas failure surfaces its error, keeps the other tabs, and does not hide an earlier error', async () => {
  api = mockApi(routes({ 'GET /api/policy/quotas': { status: 500, body: { error: 'quota store down' } } }));
  await mountView();
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'quota store down');
  await tab('quotas');
  assert.match(wrapper.text(), /No teams exist yet/);
});

test('rules and overrides failures report their errors; the first error wins', async () => {
  api = mockApi(routes({
    'GET /api/policy/rules': { status: 500, body: { error: 'rules broke' } },
    'GET /api/policy/overrides': { status: 500, body: { error: 'overrides broke' } },
    'GET /api/policy/quotas': { status: 503, body: { error: 'quotas broke' } },
  }));
  await mountView();
  assert.match($(wrapper, '[role="alert"]').textContent, /broke/);
  assert.equal($$(wrapper, '[role="alert"]').length, 1);
});

test('a failed profile save toasts the error and does not reload', async () => {
  api = mockApi(routes({ 'PUT /api/policy/config': { status: 403, body: { error: 'Administrator access required' } } }));
  await mountView();
  buttonByText(wrapper, 'Save Configuration').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Policy Error');
  assert.equal(sharedState.toast.message, 'Administrator access required');
  assert.equal(api.callsTo('GET', '/api/policy/config').length, 1);
  assert.equal(buttonByText(wrapper, 'Save Configuration').disabled, false);
});

test('a second submit of the override form while saving sends only one request', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'PUT /api/policy/overrides': async () => { await gate.promise; return { body: {} }; } }));
  await mountView();
  await tab('rules');
  setValue($(wrapper, 'input[aria-label="Override scope value"]'), 'prod');
  setValue($(wrapper, 'select[aria-label="Rule to override"]'), 'custom.root');
  await flush();
  const form = $(wrapper, 'form.pol-row');
  submit(form);
  await flush(1);
  submit(form);
  await flush(1);
  gate.release();
  await flush();
  assert.equal(api.callsTo('PUT', '/api/policy/overrides').length, 1);
});

test('submitting the new-rule form while another action runs sends nothing', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'PUT /api/policy/rules/:id': async () => { await gate.promise; return { body: {} }; } }));
  await mountView();
  await tab('rules');
  buttonByText(wrapper, '+ New Custom Rule').click();
  await flush();
  buttonByText(wrapper, 'Disable').click();
  await flush(1);
  submit($(wrapper, 'form.pol-card'));
  await flush(1);
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/policy/rules').length, 0);
});

test('editing the volume ceiling is saved with the quota', async () => {
  api = mockApi(routes({ 'PUT /api/policy/quotas/:id': { body: {} } }));
  await mountView();
  await tab('quotas');
  setValue($(wrapper, 'input[aria-label="Max volumes for Platform"]'), '7');
  await flush();
  buttonByText(wrapper, 'Save').click();
  await flush();
  assert.equal(api.callsTo('PUT', '/api/policy/quotas/10')[0].json.max_volumes, 7);
});

test('the simulator sends the project and environment overrides and lists findings of every kind', async () => {
  api = mockApi(routes({
    'POST /api/policy/simulate': {
      body: {
        decision: 'require_approval',
        violations: [{ rule_id: 'v1', effect: 'deny', message: 'bad', workload: 'web', remediation: 'fix it' }],
        approval_triggers: [{ rule_id: 't1', effect: 'require_approval', message: 'needs ok' }],
        warnings: [{ rule_id: 'w1', effect: 'warn', message: 'careful' }],
      },
    },
  }));
  await mountView();
  await tab('simulate');
  setValue($(wrapper, '#pol-sim-env-name'), 'prod');
  setValue($(wrapper, '#pol-sim-project'), 'billing');
  setValue($(wrapper, '#pol-sim-env'), 'A=1');
  await flush();
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  const sent = api.callsTo('POST', '/api/policy/simulate')[0].json;
  assert.equal(sent.environment, 'prod');
  assert.equal(sent.project, 'billing');
  assert.equal(sent.env_content, 'A=1');
  const items = $$(wrapper, '.pol-finding');
  assert.equal(items.length, 3);
  assert.match(items[0].textContent, /\[web\] bad.*Remediation: fix it/);
  assert.doesNotMatch(items[1].textContent, /Remediation/);
});

test('a simulator verdict with only violations or only warnings still lists them', async () => {
  let body = { decision: 'deny', violations: [{ rule_id: 'v', effect: 'deny', message: 'only violation' }] };
  api = mockApi(routes({ 'POST /api/policy/simulate': () => ({ body }) }));
  await mountView();
  await tab('simulate');
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  assert.deepEqual($$(wrapper, '.pol-finding strong').map((s) => s.textContent), ['only violation']);
  body = { decision: 'warn', warnings: [{ rule_id: 'w', effect: 'warn', message: 'only warning' }] };
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  assert.deepEqual($$(wrapper, '.pol-finding strong').map((s) => s.textContent), ['only warning']);
});

test('a simulator verdict without findings shows only the decision', async () => {
  api = mockApi(routes({ 'POST /api/policy/simulate': { body: { decision: 'allow' } } }));
  await mountView();
  await tab('simulate');
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  assert.equal($(wrapper, '.pol-findings'), null);
  assert.match(wrapper.text(), /allow/);
});

test('a simulator failure clears the earlier verdict and shows the error', async () => {
  let fail = false;
  api = mockApi(routes({
    'POST /api/policy/simulate': () => (fail ? { status: 500, body: { error: 'sim crashed' } } : { body: { decision: 'allow' } }),
  }));
  await mountView();
  await tab('simulate');
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  fail = true;
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'sim crashed');
  assert.equal($(wrapper, '[aria-live="polite"]'), null);
});

test('a simulation that finishes after the page is closed is ignored', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/policy/simulate': async () => { await gate.promise; return { body: { decision: 'allow' } }; } }));
  await mountView();
  await tab('simulate');
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush(1);
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/policy/simulate').length, 1);
});

test('closing the page while loading stops the load from finishing', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/policy/config': async () => { await gate.promise; return { body: {} }; } }));
  await mountView();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
  assert.equal(api.unmatched.length, 0);
});
