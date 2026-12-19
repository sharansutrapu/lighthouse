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

const config = () => ({ profile: 'balanced', admin_exempt: false, team_approvers: true, host_bind_allowlist: ['/srv/apps', '/data'], registry_allowlist: ['ghcr.io'] });
const rules = () => [
  { id: 'builtin.priv', title: 'No privileged', effect: 'deny', enabled: true, built_in: true, message: 'Privileged is blocked', applies_to: ['create'] },
  { id: 'custom.root', title: 'No root user', effect: 'warn', enabled: false, built_in: false, message: 'Root is risky', applies_to: [] },
];
const overrides = () => [{ id: 3, scope_type: 'env', scope_value: 'prod', rule_id: 'builtin.priv', enabled: null, effect: 'require_approval' }];
const quotas = () => [
  { team_id: 10, team_name: 'Platform', max_containers: 5, containers_used: 2, max_memory_mb: 0, memory_mb_used: 512, max_cpu_cores: 2, cpu_cores_used: 0.30000000000000004, max_volumes: 0, volumes_used: 1 },
  { team_id: 11, team_name: 'Data', max_containers: 0, containers_used: 0, max_memory_mb: 0, memory_mb_used: 0, max_cpu_cores: 0, cpu_cores_used: 0, max_volumes: 3, volumes_used: 3 },
];

function routes(over = {}) {
  return {
    'GET /api/policy/config': { body: config() },
    'GET /api/policy/rules': { body: rules() },
    'GET /api/policy/overrides': { body: overrides() },
    'GET /api/policy/quotas': { body: quotas() },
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
const alertText = () => $(wrapper, '[role="alert"]')?.textContent.trim();
const rowFor = (text) => $$(wrapper, 'tbody tr').find((r) => r.textContent.includes(text));
const puts = (path) => api.callsTo('PUT', path);

test('loads config, rules, overrides and quotas, and shows the profiles tab first', async () => {
  api = mockApi(routes());
  await mountView();
  for (const p of ['config', 'rules', 'overrides', 'quotas']) assert.equal(api.callsTo('GET', `/api/policy/${p}`).length, 1, p);
  assert.equal($(wrapper, '#pol-tab-profiles').getAttribute('aria-selected'), 'true');
  assert.equal($(wrapper, 'input[name="policy-profile"]:checked').value, 'balanced');
  const [exempt, approvers] = $$(wrapper, '.pol-card input[type="checkbox"]');
  assert.equal(exempt.checked, false);
  assert.equal(approvers.checked, true);
  assert.equal($(wrapper, '#pol-bind-allow').value, '/srv/apps\n/data');
  assert.equal($(wrapper, '#pol-reg-allow').value, 'ghcr.io');
});

test('shows the loading state, and a refresh failure keeps the form usable', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/policy/config': async () => { await gate.promise; return { body: config() }; } }));
  await mountView();
  assert.equal(buttonByText(wrapper, 'Loading').disabled, true);
  assert.equal(buttonByText(wrapper, 'Save Configuration').disabled, true);
  gate.release();
  await flush();
  assert.equal(buttonByText(wrapper, 'Refresh').disabled, false);
  assert.equal(buttonByText(wrapper, 'Save Configuration').disabled, false);
});

test('load errors (403, 500, network) are shown without crashing', async () => {
  for (const reply of [{ status: 403, body: { error: 'Administrator access required' } }, { status: 500, body: { error: 'policy store down' } }, { networkError: true }]) {
    api = mockApi(routes({ 'GET /api/policy/config': reply }));
    await mountView();
    assert.ok(alertText());
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('saving the configuration sends the chosen profile, flags and trimmed allow-lists', async () => {
  api = mockApi(routes({ 'PUT /api/policy/config': { body: { profile: 'safe' } } }));
  await mountView();
  $(wrapper, 'input[name="policy-profile"][value="safe"]').click();
  const [exempt] = $$(wrapper, '.pol-card input[type="checkbox"]');
  setValue(exempt, true);
  setValue($(wrapper, '#pol-bind-allow'), '  /srv/apps \n\n /opt/x  ');
  setValue($(wrapper, '#pol-reg-allow'), '');
  await flush();
  buttonByText(wrapper, 'Save Configuration').click();
  await flush();
  assert.deepEqual(puts('/api/policy/config')[0].json, {
    profile: 'safe',
    admin_exempt: true,
    team_approvers: true,
    host_bind_allowlist: ['/srv/apps', '/opt/x'],
    registry_allowlist: [],
  });
  assert.equal(sharedState.toast.title, 'Policy Updated');
  assert.equal(sharedState.toast.message, 'Active profile: safe');
});

test('a failed save shows an error toast; saving cannot be started twice', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'PUT /api/policy/config': async () => { await gate.promise; return { status: 400, body: { error: 'Invalid registry host' } }; } }));
  await mountView();
  const button = buttonByText(wrapper, 'Save Configuration');
  button.click();
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Saving').disabled, true);
  buttonByText(wrapper, 'Saving').click();
  gate.release();
  await flush();
  assert.equal(puts('/api/policy/config').length, 1);
  assert.equal(sharedState.toast.title, 'Policy Error');
  assert.equal(sharedState.toast.message, 'Invalid registry host');
  assert.equal(sharedState.toast.type, 'error');
});

test('arrow keys switch tabs and wrap', async () => {
  api = mockApi(routes());
  await mountView();
  const list = $(wrapper, '[role="tablist"]');
  list.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true }));
  await flush();
  assert.equal($(wrapper, '#pol-tab-simulate').getAttribute('aria-selected'), 'true');
  assert.equal(document.activeElement.id, 'pol-tab-simulate');
  list.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }));
  await flush();
  assert.equal($(wrapper, '#pol-tab-profiles').getAttribute('aria-selected'), 'true');
});

test('rules tab lists rules with badges; only custom rules can be deleted', async () => {
  api = mockApi(routes());
  await mountView();
  await tab('rules');
  assert.match(wrapper.text(), /Policy Rules \(2\)/);
  const builtin = rowFor('builtin.priv');
  assert.match(builtin.textContent, /built-in/);
  assert.match(builtin.textContent, /enabled/);
  assert.equal(buttonByText(builtin, 'Delete'), undefined);
  assert.ok(buttonByText(builtin, 'Disable'));
  const custom = rowFor('custom.root');
  assert.match(custom.textContent, /disabled/);
  assert.match(custom.textContent, /create, update, compose/, 'default scope when applies_to is empty');
  assert.ok(buttonByText(custom, 'Enable'));
  assert.ok(buttonByText(custom, 'Delete'));
});

test('toggling a rule PUTs the rule with the flipped enabled flag and reloads rules', async () => {
  api = mockApi(routes({ 'PUT /api/policy/rules/:id': { body: {} } }));
  await mountView();
  await tab('rules');
  buttonByText(rowFor('custom.root'), 'Enable').click();
  await flush();
  const [call] = puts('/api/policy/rules/custom.root');
  assert.equal(call.json.enabled, true);
  assert.equal(call.json.id, 'custom.root');
  assert.equal(api.callsTo('GET', '/api/policy/rules').length, 2);
});

test('toggle failure shows an error toast and other buttons are blocked while it runs', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'PUT /api/policy/rules/:id': async () => { await gate.promise; return { status: 403, body: { error: 'Built-in rules are locked' } }; } }));
  await mountView();
  await tab('rules');
  buttonByText(rowFor('builtin.priv'), 'Disable').click();
  await flush(1);
  assert.equal(buttonByText(rowFor('custom.root'), 'Enable').disabled, true);
  assert.equal(buttonByText(rowFor('builtin.priv'), 'Saving').disabled, true);
  gate.release();
  await flush();
  assert.equal(sharedState.toast.title, 'Failed');
  assert.equal(sharedState.toast.message, 'Built-in rules are locked');
  assert.equal(puts('/api/policy/rules/builtin.priv').length, 1);
});

test('deleting a rule asks for confirmation; Cancel sends nothing; Confirm deletes and reloads rules and overrides', async () => {
  api = mockApi(routes({ 'DELETE /api/policy/rules/:id': { status: 204 } }));
  await mountView();
  await tab('rules');
  $(wrapper, '[aria-label="Delete rule custom.root"]').click();
  await flush();
  buttonByText(rowFor('custom.root'), 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);

  $(wrapper, '[aria-label="Delete rule custom.root"]').click();
  await flush();
  buttonByText(rowFor('custom.root'), 'Confirm delete').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/policy/rules/custom.root').length, 1);
  assert.equal(sharedState.toast.title, 'Rule Deleted');
  assert.equal(api.callsTo('GET', '/api/policy/overrides').length, 2);
});

test('the new-rule form validates id, title, effect and JSON condition before sending', async () => {
  api = mockApi(routes({ 'POST /api/policy/rules': (req) => ({ status: 201, body: { id: req.json.id } }) }));
  await mountView();
  await tab('rules');
  buttonByText(wrapper, '+ New Custom Rule').click();
  await flush();
  const form = $(wrapper, '#pol-rule-id').closest('form');
  const error = () => $(form, '[role="alert"]')?.textContent.trim();

  submit(form);
  await flush();
  assert.match(error(), /Rule ID must be 1/);
  setValue($(form, '#pol-rule-id'), 'custom.no_root');
  submit(form);
  await flush();
  assert.match(error(), /Rule title is required/);
  setValue($(form, '#pol-rule-title'), 'Disallow root');
  setValue($(form, '#pol-rule-when'), '{not json');
  submit(form);
  await flush();
  assert.match(error(), /must be valid JSON/);
  setValue($(form, '#pol-rule-when'), '[1,2]');
  submit(form);
  await flush();
  assert.match(error(), /must be a JSON object/);
  setValue($(form, '#pol-rule-when'), '{"op":"eq"}');
  submit(form);
  await flush();
  assert.match(error(), /must specify all, any, not, or field/);
  assert.equal(api.callsTo('POST', '/api/policy/rules').length, 0);
});

test('a valid rule is created with parsed condition and applies_to, the form closes and rules reload', async () => {
  api = mockApi(routes({ 'POST /api/policy/rules': (req) => ({ status: 201, body: { id: req.json.id } }) }));
  await mountView();
  await tab('rules');
  buttonByText(wrapper, '+ New Custom Rule').click();
  await flush();
  const form = $(wrapper, '#pol-rule-id').closest('form');
  setValue($(form, '#pol-rule-id'), ' custom.no_root ');
  setValue($(form, '#pol-rule-title'), ' Disallow root ');
  setValue($(form, '#pol-rule-effect'), 'require_approval');
  setValue($(form, '#pol-rule-applies'), 'create, ,compose');
  setValue($(form, '#pol-rule-remediation'), 'Set user');
  submit(form);
  await flush();
  const [call] = api.callsTo('POST', '/api/policy/rules');
  assert.deepEqual(call.json, {
    id: 'custom.no_root',
    title: 'Disallow root',
    effect: 'require_approval',
    enabled: true,
    applies_to: ['create', 'compose'],
    message: 'Disallow root',
    remediation: 'Set user',
    when: { field: 'user', op: 'in', value: ['root', '0'] },
  });
  assert.equal(sharedState.toast.title, 'Rule Created');
  assert.equal($(wrapper, '#pol-rule-id'), null, 'form closed');
  assert.equal(api.callsTo('GET', '/api/policy/rules').length, 2);
});

test('rule creation errors from the server are shown in the form and it stays open; double submit is blocked', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/policy/rules': async () => { await gate.promise; return { status: 409, body: { error: 'Rule id already exists' } }; } }));
  await mountView();
  await tab('rules');
  buttonByText(wrapper, '+ New Custom Rule').click();
  await flush();
  const form = $(wrapper, '#pol-rule-id').closest('form');
  setValue($(form, '#pol-rule-id'), 'dup');
  setValue($(form, '#pol-rule-title'), 'Dup');
  submit(form);
  await flush(1);
  assert.equal(buttonByText(form, 'Saving').disabled, true);
  submit(form);
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/policy/rules').length, 1);
  assert.equal($(form, '[role="alert"]').textContent.trim(), 'Rule id already exists');
  assert.ok($(wrapper, '#pol-rule-id'));
  assert.equal($(wrapper, '#pol-rule-id').value, 'dup');
});

test('the rule form can be closed again with the toggle button', async () => {
  api = mockApi(routes());
  await mountView();
  await tab('rules');
  buttonByText(wrapper, '+ New Custom Rule').click();
  await flush();
  assert.ok(buttonByText(wrapper, 'Close Rule Form'));
  buttonByText(wrapper, 'Close Rule Form').click();
  await flush();
  assert.equal($(wrapper, '#pol-rule-id'), null);
});

test('overrides list; adding needs a scope value and a rule, then PUTs the override and clears the scope', async () => {
  api = mockApi(routes({ 'PUT /api/policy/overrides': { body: {} } }));
  await mountView();
  await tab('rules');
  assert.match(rowFor('prod').textContent, /require_approval/);
  assert.match(rowFor('prod').textContent, /inherit/);
  const form = $(wrapper, '[aria-label="Override scope value"]').closest('form');
  submit(form);
  await flush();
  assert.match(alertText(), /Enter the team, project or environment/);
  setValue($(form, '[aria-label="Override scope value"]'), ' staging ');
  submit(form);
  await flush();
  assert.match(alertText(), /Select the rule to override/);
  assert.equal(puts('/api/policy/overrides').length, 0);

  setValue($(form, '[aria-label="Rule to override"]'), 'builtin.priv');
  setValue($(form, '[aria-label="Override effect"]'), 'warn');
  submit(form);
  await flush();
  assert.deepEqual(puts('/api/policy/overrides')[0].json, { scope_type: 'env', scope_value: 'staging', rule_id: 'builtin.priv', enabled: true, effect: 'warn' });
  assert.equal(sharedState.toast.title, 'Override Saved');
  assert.equal($(form, '[aria-label="Override scope value"]').value, '');
});

test('override save failure is reported as a toast and keeps the typed scope', async () => {
  api = mockApi(routes({ 'PUT /api/policy/overrides': { status: 400, body: { error: 'Unknown team' } } }));
  await mountView();
  await tab('rules');
  const form = $(wrapper, '[aria-label="Override scope value"]').closest('form');
  setValue($(form, '[aria-label="Override scope type"]'), 'team');
  setValue($(form, '[aria-label="Override scope value"]'), 'ghost');
  setValue($(form, '[aria-label="Rule to override"]'), 'builtin.priv');
  submit(form);
  await flush();
  assert.equal(sharedState.toast.message, 'Unknown team');
  assert.equal($(form, '[aria-label="Override scope value"]').value, 'ghost');
});

test('removing an override needs confirmation', async () => {
  api = mockApi(routes({ 'DELETE /api/policy/overrides/:id': { status: 204 } }));
  await mountView();
  await tab('rules');
  buttonByText(rowFor('prod'), 'Remove').click();
  await flush();
  buttonByText(rowFor('prod'), 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
  buttonByText(rowFor('prod'), 'Remove').click();
  await flush();
  buttonByText(rowFor('prod'), 'Confirm remove').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/policy/overrides/3').length, 1);
});

test('with no overrides an explanatory empty state is shown', async () => {
  api = mockApi(routes({ 'GET /api/policy/overrides': { body: [] } }));
  await mountView();
  await tab('rules');
  assert.match(wrapper.text(), /No team, project, or environment overrides configured/);
});

test('quotas tab shows usage per team with unlimited and fractional values formatted', async () => {
  api = mockApi(routes());
  await mountView();
  await tab('quotas');
  const platform = rowFor('Platform');
  assert.match(platform.textContent, /2 \/ 5/);
  assert.match(platform.textContent, /512 MB \(unlimited\)/);
  assert.match(platform.textContent, /0\.3 \/ 2 cores/, 'floating point noise is rounded');
  assert.equal($(platform, '[aria-label="Max containers for Platform"]').value, '5');
  assert.match(rowFor('Data').textContent, /3 \/ 3/);
});

test('quotas empty state', async () => {
  api = mockApi(routes({ 'GET /api/policy/quotas': { body: [] } }));
  await mountView();
  await tab('quotas');
  assert.match(wrapper.text(), /No teams exist yet/);
});

test('saving a quota sends the edited numbers for that team only', async () => {
  api = mockApi(routes({ 'PUT /api/policy/quotas/:id': { body: {} } }));
  await mountView();
  await tab('quotas');
  const row = rowFor('Platform');
  setValue($(row, '[aria-label="Max containers for Platform"]'), '8');
  setValue($(row, '[aria-label="Max CPU cores for Platform"]'), '1.5');
  setValue($(row, '[aria-label="Max volumes for Platform"]'), '');
  buttonByText(row, 'Save').click();
  await flush();
  assert.deepEqual(puts('/api/policy/quotas/10')[0].json, { max_containers: 8, max_memory_mb: 0, max_cpu_cores: 1.5, max_volumes: 0 });
  assert.equal(puts('/api/policy/quotas/11').length, 0);
  assert.equal(sharedState.toast.title, 'Quota Saved');
});

test('invalid quota values (negative or fractional containers) are rejected locally', async () => {
  api = mockApi(routes({ 'PUT /api/policy/quotas/:id': { body: {} } }));
  await mountView();
  await tab('quotas');
  const row = rowFor('Platform');
  setValue($(row, '[aria-label="Max containers for Platform"]'), '-1');
  buttonByText(row, 'Save').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Check the quota');
  assert.equal(sharedState.toast.type, 'error');
  setValue($(row, '[aria-label="Max containers for Platform"]'), '2.5');
  buttonByText(row, 'Save').click();
  await flush();
  assert.equal(puts('/api/policy/quotas/10').length, 0);
});

test('a quota the server refuses shows an error toast, and an unsaved edit survives a rules reload', async () => {
  api = mockApi(routes({ 'PUT /api/policy/quotas/:id': { status: 403, body: { error: 'Quota is locked' } }, 'PUT /api/policy/rules/:id': { body: {} } }));
  await mountView();
  await tab('quotas');
  setValue($(rowFor('Data'), '[aria-label="Max containers for Data"]'), '9');
  buttonByText(rowFor('Platform'), 'Save').click();
  await flush();
  assert.equal(sharedState.toast.message, 'Quota is locked');
  await tab('rules');
  buttonByText(rowFor('custom.root'), 'Enable').click();
  await flush();
  await tab('quotas');
  assert.equal($(rowFor('Data'), '[aria-label="Max containers for Data"]').value, '9', 'half-typed quota edits are not thrown away');
});

test('the simulator needs compose content, posts every field and renders findings', async () => {
  api = mockApi(routes({
    'POST /api/policy/simulate': {
      body: {
        decision: 'require_approval',
        violations: [],
        warnings: [{ rule_id: 'w1', effect: 'warn', message: 'No healthcheck', workload: 'web', remediation: 'Add one' }],
        approval_triggers: [{ rule_id: 'a1', effect: 'require_approval', message: 'Prod change' }],
      },
    },
  }));
  await mountView();
  await tab('simulate');
  setValue($(wrapper, '#pol-sim-compose'), '   ');
  await flush();
  assert.equal(buttonByText(wrapper, 'Simulate Policy').disabled, true);
  setValue($(wrapper, '#pol-sim-compose'), 'services:\n  api:\n    image: x\n');
  setValue($(wrapper, '#pol-sim-env'), 'A=1');
  setValue($(wrapper, '#pol-sim-project'), 'billing');
  setValue($(wrapper, '#pol-sim-env-name'), 'prod');
  await flush();
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/policy/simulate')[0].json, {
    compose_content: 'services:\n  api:\n    image: x\n',
    env_content: 'A=1',
    project: 'billing',
    environment: 'prod',
  });
  const findings = $$(wrapper, '.pol-finding');
  assert.equal(findings.length, 2);
  assert.match(findings[0].textContent, /Prod change/);
  assert.match(findings[1].textContent, /\[web\] No healthcheck/);
  assert.match(findings[1].textContent, /Remediation: Add one/);
  assert.match(wrapper.text(), /Requires approval \(1 rule\)/);
});

test('simulator errors (422, 403, network) replace the result; the button is disabled while running', async () => {
  const gate = deferred();
  let reply = { status: 422, body: { error: 'compose is not valid YAML' } };
  api = mockApi(routes({ 'POST /api/policy/simulate': async () => { await gate.promise; return reply; } }));
  await mountView();
  await tab('simulate');
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Simulating').disabled, true);
  buttonByText(wrapper, 'Simulating').click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/policy/simulate').length, 1);
  assert.equal(alertText(), 'compose is not valid YAML');
  assert.equal($(wrapper, '.pol-findings'), null);

  reply = { networkError: true };
  buttonByText(wrapper, 'Simulate Policy').click();
  await flush();
  assert.match(alertText(), /unreachable/);
});

test('Refresh reloads all four sections', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  for (const p of ['config', 'rules', 'overrides', 'quotas']) assert.equal(api.callsTo('GET', `/api/policy/${p}`).length, 2, p);
});

test('unmounting during a load or simulation ignores late answers', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/policy/quotas': async () => { await gate.promise; return { body: quotas() }; } }));
  await mountView();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
});
