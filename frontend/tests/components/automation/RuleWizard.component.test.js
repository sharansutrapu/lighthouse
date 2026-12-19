import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import RuleWizard from '../../../src/features/automation/RuleWizard.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, operations, press, setValue, settle, signIn, signOut, text, triggers } from './_helpers.js';

let api;
let wrapper;

async function setup({ props = {}, routes = {} } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  api = mockApi({
    'GET /api/automation/triggers': { body: triggers() },
    'POST /api/automation/rules': { status: 201, body: { id: 21 } },
    'PUT /api/automation/rules/:id': { body: { id: 3 } },
    'POST /api/automation/backtest': { body: { supported: true, days: 7, would_fire: 0, events_considered: 0, skipped: {}, per_day: [], timeline: [], approximations: [], sources: [], containers: [] } },
    ...routes,
  });
  wrapper = mount(RuleWizard, { attachTo: document.body, props: { operations: operations(), ...props } });
  await settle();
}
const section = (name) => $(`section[aria-label="${name}"]`);
const visible = (name) => section(name).style.display !== 'none';
const current = () => ['Trigger', 'Scope', 'Action', 'Guards and review'].find((name) => visible(name));
const fill = async (id, value) => {
  setValue($(`#${id}`), value);
  await settle(2);
};
const next = async () => {
  button('Next').click();
  await settle();
};
const back = async () => {
  button('Back').click();
  await settle();
};
const errors = () => $$('.au-error[role="alert"]').filter((e) => e.offsetParent !== null && e.closest('section')?.style.display !== 'none').map((e) => e.textContent);
const chooseTrigger = async (type) => {
  const radio = $$('input[name="wizard-trigger"]')[triggers().findIndex((t) => t.type === type)];
  setValue(radio, true);
  await settle(2);
};
const posts = () => api.callsTo('POST', '/api/automation/rules');
const saveButton = () => button('Create rule') || button('Save changes') || button('Saving…');
const savedRule = (over = {}) => ({
  id: 3, name: 'Disk guard', enabled: true, dry_run: false, trigger_type: 'disk_high', trigger_params: { percent: 90 }, scope: {}, op_id: 'images.prune', params: { mode: 'safe' },
  notify_human: true, notify_message: 'check it', cooldown_seconds: 900, max_attempts_per_hour: 2, breaker_threshold: 4, prod_opt_in: false, ...over,
});

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('RuleWizard loads the trigger types and starts on the first step with a new, empty rule', async () => {
  await setup();
  assert.equal($('h2').textContent, 'New automation rule');
  assert.equal(api.callsTo('GET', '/api/automation/triggers').length, 1);
  assert.equal(current(), 'Trigger');
  assert.deepEqual($$('.au-step').map((s) => s.textContent.trim()), ['1. Trigger', '2. Scope', '3. Action', '4. Guards & review']);
  assert.equal($('.au-step.current').getAttribute('aria-current'), 'step');
  assert.equal($$('.au-step[aria-current]').length, 1);
  assert.equal(button('Back'), undefined);
  assert.ok(button('Next'));
  assert.equal(button('Create rule'), undefined);
  assert.equal($('input[name="wizard-trigger"]:checked').parentElement.textContent.includes('Unhealthy for a while'), true);
  assert.equal($('#wizard-minutes').value, '3');
  assert.match(text(section('Trigger')), /From 1 to 1440\./);
});

test('RuleWizard shows a loading state, then a retryable error if the trigger types cannot be loaded', async () => {
  const gate = deferred();
  await setup({ routes: { 'GET /api/automation/triggers': async () => { await gate.promise; return { body: triggers() }; } } });
  assert.equal($('[role="status"]').textContent, 'Loading…');
  assert.equal(button('Next').disabled, true);
  gate.resolve();
  await settle();
  assert.equal($('[role="status"]'), null);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  for (const [route, message] of [
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'GET /api/automation/triggers': route } });
    assert.match($('[role="alert"]').textContent, new RegExp(`Could not load the trigger types: ${message}`));
    assert.equal(button('Next').disabled, true);
    assert.equal($('.au-steps'), null);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }

  let attempt = 0;
  await setup({ routes: { 'GET /api/automation/triggers': () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: triggers() }) } });
  button('Try again').click();
  await settle();
  assert.equal($('[role="alert"]'), null);
  assert.ok($('.au-steps'));
  assert.equal(button('Next').disabled, false);
});

test('RuleWizard lists the trigger types, disabling the ones that are not available', async () => {
  await setup();
  const radios = $$('input[name="wizard-trigger"]');
  assert.equal(radios.length, 4);
  assert.equal(radios[3].disabled, true);
  assert.match(radios[3].parentElement.textContent, /Needs LightHouse in hub mode\./);
  assert.equal(radios[0].disabled, false);
  assert.equal(radios[0].checked, true);
});

test('RuleWizard changing the trigger swaps its tunables and resets them to the defaults', async () => {
  await setup();
  await fill('wizard-minutes', '10');
  await chooseTrigger('restart_loop');
  assert.equal($('#wizard-minutes'), null);
  assert.equal($('#wizard-deaths').value, '3');
  assert.equal($('#wizard-window_minutes').value, '10');
  await chooseTrigger('disk_high');
  assert.equal($('#wizard-percent').value, '85');
  assert.match(text(section('Trigger')), /From 50 to 99\./);
  await chooseTrigger('unhealthy_for');
  assert.equal($('#wizard-minutes').value, '3', 'the earlier edit was replaced by the default');
});

test('RuleWizard checks the tunables before moving on and only shows messages for the current step', async () => {
  await setup();
  await fill('wizard-minutes', '0');
  assert.deepEqual(errors(), [], 'nothing is flagged before leaving the step');
  await next();
  assert.equal(current(), 'Trigger', 'stays put');
  assert.deepEqual(errors(), ['Minutes must be a whole number from 1 to 1440.']);
  assert.equal($('#wizard-minutes').getAttribute('aria-invalid'), 'true');

  await fill('wizard-minutes', '1.5');
  assert.deepEqual(errors(), ['Minutes must be a whole number from 1 to 1440.']);
  await fill('wizard-minutes', '1441');
  assert.deepEqual(errors(), ['Minutes must be a whole number from 1 to 1440.']);
  await fill('wizard-minutes', '1440');
  assert.deepEqual(errors(), [], 'fixed as soon as the value is valid');
  await next();
  assert.equal(current(), 'Scope');
});

test('RuleWizard refuses a trigger that needs hub mode', async () => {
  await setup();
  const offline = $$('input[name="wizard-trigger"]')[3];
  offline.disabled = false;
  setValue(offline, true);
  await settle(2);
  await next();
  assert.equal(current(), 'Trigger');
  assert.deepEqual(errors(), ['This trigger needs LightHouse to run in hub mode.']);
});

test('RuleWizard Back returns to the previous step with what was entered', async () => {
  await setup();
  await next();
  await fill('wizard-regex', '^web');
  await back();
  assert.equal(current(), 'Trigger');
  await next();
  assert.equal($('#wizard-regex').value, '^web');
});

test('RuleWizard validates the scope of a container rule', async () => {
  await setup();
  await next();
  assert.equal(current(), 'Scope');
  await fill('wizard-regex', '([');
  await fill('wizard-env', 'not valid!');
  await next();
  assert.equal(current(), 'Scope');
  assert.deepEqual(errors().sort(), ['Use 1-40 letters, digits, dots, dashes or underscores.', 'This is not a valid regular expression.'].sort());
  assert.equal($('#wizard-regex').getAttribute('aria-invalid'), 'true');

  await fill('wizard-regex', 'x'.repeat(201));
  assert.match(errors().find((e) => /pattern/.test(e)), /at most 200 characters/);
  await fill('wizard-regex', '^web-.*');
  await fill('wizard-env', 'prod-1');
  assert.deepEqual(errors(), []);
  await next();
  assert.equal(current(), 'Action');
});

test('RuleWizard shows no container scope for a disk rule, and only a node field in hub mode', async () => {
  await setup();
  await chooseTrigger('disk_high');
  await next();
  assert.equal($('#wizard-regex'), null);
  assert.match(text(section('Scope')), /Disk rules look at the host LightHouse runs on/);
  assert.equal($('#wizard-node'), null);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  sharedState.deploymentMode = 'hub';
  await setup();
  await chooseTrigger('disk_high');
  await next();
  await fill('wizard-node', 'node-7');
  await next();
  assert.deepEqual(errors(), ['Disk rules look at the host LightHouse runs on; leave the node empty.']);
  await fill('wizard-node', '');
  await next();
  assert.equal(current(), 'Action');
});

test('RuleWizard validates the node of a container rule in hub mode', async () => {
  sharedState.deploymentMode = 'hub';
  await setup();
  await next();
  assert.match($('#wizard-node').placeholder, /Any node/);
  await fill('wizard-node', 'bad node!');
  await next();
  assert.deepEqual(errors(), ['Use "local" or the id of a connected node.']);
  await fill('wizard-node', 'local');
  await next();
  assert.equal(current(), 'Action');
});

test('RuleWizard requires an operation, and a rule can only notify instead', async () => {
  await setup();
  await next();
  await next();
  assert.equal(current(), 'Action');
  await next();
  assert.equal(current(), 'Action');
  assert.deepEqual(errors(), ['Choose the operation to run.']);
  assert.equal($('#wizard-op').getAttribute('aria-invalid'), 'true');

  setValue($('input[name="wizard-action"][type="radio"]:not(:checked)'), true);
  await settle(2);
  assert.equal($('#wizard-op'), null);
  assert.ok($('#wizard-message'), 'a notify-only rule has a message');
  await next();
  assert.equal(current(), 'Guards and review');
});

test('RuleWizard groups operations, disables forbidden ones, and fills in the triggering container', async () => {
  await setup();
  await next();
  await next();
  assert.deepEqual($$('#wizard-op optgroup').map((g) => g.label), ['Containers', 'Images', 'Stacks']);
  const forbidden = $$('#wizard-op option').find((o) => o.value === 'stack.redeploy');
  assert.equal(forbidden.disabled, true);
  assert.match(forbidden.textContent, /not permitted/);

  await fill('wizard-op', 'container.restart');
  assert.match(text(section('Action')), /Restart container/);
  assert.ok($('.au-callout.warn'), 'medium risk is a warning');
  assert.match(text($('.au-callout.warn')), /medium risk/);
  assert.equal($$('input[type="radio"][name^="wizard-param"]').length, 2);
  assert.equal($$('input[type="radio"][name^="wizard-param"]')[0].checked, true, 'acts on the container that triggered it');

  await fill('wizard-op', 'images.prune');
  assert.ok($('.au-callout.bad'), 'high risk is shown as such');
  await fill('wizard-op', 'system.ping');
  assert.ok($('.au-callout.info'));
});

test('RuleWizard validates operation parameters and rejects unknown placeholders', async () => {
  await setup();
  await next();
  await next();
  await fill('wizard-op', 'images.prune');
  await next();
  assert.deepEqual(errors(), ['Mode is required.']);
  await fill('wizard-param-mode', 'safe');
  await fill('wizard-param-older_than_days', 'old');
  await next();
  assert.deepEqual(errors(), ['Older than (days) must be a whole number.']);
  await fill('wizard-param-older_than_days', '');
  await fill('wizard-param-note', 'because {{nope}}');
  await next();
  assert.deepEqual(errors(), ['note: unknown placeholder {{nope}}. Use {{container}}, {{node}} or {{reason}}.']);
  await fill('wizard-param-note', 'because {{reason}} on {{node}}');
  await next();
  assert.equal(current(), 'Guards and review');
});

test('RuleWizard offers a notification message only when the rule notifies', async () => {
  await setup();
  await next();
  await next();
  await fill('wizard-op', 'system.ping');
  assert.equal($('#wizard-message'), null);
  setValue($('.au-check input[type="checkbox"]', section('Action')), true);
  await settle(2);
  assert.ok($('#wizard-message'));
  await fill('wizard-message', 'x'.repeat(301));
  await next();
  assert.match(errors()[0], /The message must be at most 300 characters\./);
  await fill('wizard-message', 'Please look.');
  await next();
  assert.equal(current(), 'Guards and review');
});

test('RuleWizard validates the guards and the name on the last step', async () => {
  await setup();
  for (let i = 0; i < 2; i += 1) await next();
  await fill('wizard-op', 'system.ping');
  await next();
  assert.equal(current(), 'Guards and review');
  assert.ok(button('Create rule'));
  assert.equal(button('Next'), undefined);
  assert.equal($('#wizard-cooldown').value, '300');
  assert.equal($('#wizard-attempts').value, '3');
  assert.equal($('#wizard-breaker').value, '3');
  assert.match(text(section('Guards and review')), /Now: 5 minutes\./);

  await fill('wizard-cooldown', '10');
  await fill('wizard-attempts', '61');
  await fill('wizard-breaker', '0');
  button('Create rule').click();
  await settle();
  assert.deepEqual(errors().sort(), [
    'Attempts per hour must be 1 to 60.',
    'Give it a name of up to 100 characters.',
    'The breaker threshold must be 1 to 20.',
    'The cooldown must be 30 to 86400 seconds.',
  ].sort());
  assert.equal(posts().length, 0);
});

test('RuleWizard describes the cooldown in friendly units', async () => {
  await setup();
  for (let i = 0; i < 2; i += 1) await next();
  await fill('wizard-op', 'system.ping');
  await next();
  for (const [value, expected] of [['45', '45 seconds'], ['600', '10 minutes'], ['7200', '2 hours'], ['5400', '90 minutes'], ['9000', '2.5 hours'], ['', '—']]) {
    await fill('wizard-cooldown', value);
    assert.match(text(section('Guards and review')), new RegExp(`Now: ${expected}\\.`), value);
  }
});

test('RuleWizard sums up the rule in a sentence and says new rules start in dry-run', async () => {
  await setup();
  await next();
  await fill('wizard-regex', '^web');
  await next();
  await fill('wizard-op', 'container.restart');
  await next();
  await fill('wizard-name', 'Restart web');
  const sentence = $('.au-callout.info strong').textContent;
  assert.equal(sentence, 'When a container has been unhealthy for 3 minutes (names matching ^web) → Restart container');
  assert.match(text(section('Guards and review')), /New rules start in dry-run: they write what they would do to the log and change nothing until you switch them on\./);
});

test('RuleWizard creates the rule with exactly the entered settings', async () => {
  await setup();
  await fill('wizard-minutes', '5');
  await next();
  await fill('wizard-regex', '^web');
  await fill('wizard-env', 'staging');
  setValue($('input[type="checkbox"]:not([data-x])', section('Scope')), true);
  await settle(2);
  await next();
  await fill('wizard-op', 'container.restart');
  setValue($$('.au-check input[type="checkbox"]', section('Action')).at(-1), true);
  await settle(2);
  await fill('wizard-message', ' Check it ');
  await next();
  await fill('wizard-name', '  Restart web ');
  await fill('wizard-cooldown', '600');
  await fill('wizard-attempts', '2');
  await fill('wizard-breaker', '4');
  button('Create rule').click();
  await settle();

  assert.equal(posts().length, 1);
  assert.deepEqual(posts()[0].json, {
    name: 'Restart web', enabled: true, trigger_type: 'unhealthy_for', trigger_params: { minutes: 5 }, scope: { container_regex: '^web', env: 'staging' },
    op_id: 'container.restart', params: { container: '{{container}}' }, notify_human: true, notify_message: 'Check it', cooldown_seconds: 600,
    max_attempts_per_hour: 2, breaker_threshold: 4, prod_opt_in: true,
  });
  assert.equal(wrapper.emitted('saved').length, 1);
  assert.deepEqual(wrapper.emitted('saved')[0][0], { id: 21 });
  assert.equal(sharedState.toast.title, 'Rule created');
  assert.equal(sharedState.toast.message, 'Restart web starts in dry-run mode.');
});

test('RuleWizard creates a notify-only rule without an operation', async () => {
  await setup();
  await chooseTrigger('disk_high');
  await fill('wizard-percent', '92');
  await next();
  await next();
  setValue($('input[name="wizard-action"]:not(:checked)'), true);
  await settle(2);
  await next();
  await fill('wizard-name', 'Disk alert');
  button('Create rule').click();
  await settle();
  assert.deepEqual(posts()[0].json, {
    name: 'Disk alert', enabled: true, trigger_type: 'disk_high', trigger_params: { percent: 92 }, scope: {}, op_id: '', params: {}, notify_human: true,
    notify_message: '', cooldown_seconds: 300, max_attempts_per_hour: 3, breaker_threshold: 3, prod_opt_in: false,
  });
});

test('RuleWizard drops container scope and placeholders when the trigger stops being about a container', async () => {
  await setup();
  await next();
  await fill('wizard-regex', '^web');
  await next();
  await fill('wizard-op', 'container.restart');
  await back();
  await back();
  await chooseTrigger('disk_high');
  await next();
  await next();
  await fill('wizard-op', 'system.ping');
  await next();
  await fill('wizard-name', 'Disk');
  button('Create rule').click();
  await settle();
  assert.deepEqual(posts()[0].json.scope, {});
  assert.deepEqual(posts()[0].json.params, {});
});

test('RuleWizard jumps back to the earliest step with a mistake when saving', async () => {
  await setup();
  await next();
  await fill('wizard-regex', '^ok');
  await next();
  await fill('wizard-op', 'system.ping');
  await next();
  await fill('wizard-name', 'Fine');
  await back();
  await back();
  await fill('wizard-regex', '([');
  await next();
  assert.equal(current(), 'Scope');
  await fill('wizard-regex', '^ok');
  await next();
  await next();
  await fill('wizard-name', 'Fine');
  await fill('wizard-cooldown', '1');
  button('Create rule').click();
  await settle();
  assert.equal(current(), 'Guards and review');
  assert.equal(posts().length, 0);

  await back();
  await back();
  await back();
  await fill('wizard-minutes', '0');
  await next();
  assert.equal(current(), 'Trigger');
});

test('RuleWizard shows server refusals on save (400, 403, 409, 401, network) and allows another try', async () => {
  for (const [route, message] of [
    [{ status: 400, body: { error: 'invalid scope' } }, 'invalid scope'],
    [{ status: 403, body: { error: 'You may not create rules' } }, 'You may not create rules'],
    [{ status: 409, body: { error: 'name already used' } }, 'name already used'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'POST /api/automation/rules': route } });
    await next();
    await next();
    await fill('wizard-op', 'system.ping');
    await next();
    await fill('wizard-name', 'R');
    button('Create rule').click();
    await settle();
    assert.equal($('.au-callout.bad[role="alert"]').textContent.trim(), message);
    assert.equal(wrapper.emitted('saved'), undefined);
    assert.equal(button('Create rule').disabled, false);
    assert.equal(sharedState.toast.visible, false);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('RuleWizard blocks a double save and cannot be closed while saving', async () => {
  const gate = deferred();
  await setup({ routes: { 'POST /api/automation/rules': async () => { await gate.promise; return { status: 201, body: { id: 1 } }; } } });
  await next();
  await next();
  await fill('wizard-op', 'system.ping');
  await next();
  await fill('wizard-name', 'R');
  const create = button('Create rule');
  create.click();
  create.click();
  await settle();
  assert.equal(button('Saving…').disabled, true);
  assert.equal(button('Cancel').disabled, true);
  assert.equal(button('Back').disabled, true);
  button('Cancel').click();
  press($('[role="dialog"]'), 'Escape');
  $('button[aria-label="Close"]').click();
  assert.equal(wrapper.emitted('close'), undefined);
  gate.resolve();
  await settle();
  assert.equal(posts().length, 1);
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('RuleWizard Cancel, Close and Escape close it without saving', async () => {
  await setup();
  button('Cancel').click();
  press($('[role="dialog"]'), 'Escape');
  $('button[aria-label="Close"]').click();
  assert.equal(wrapper.emitted('close').length, 3);
  assert.equal(posts().length, 0);
});

test('RuleWizard edits an existing rule: values loaded, saved with PUT, and a live rule warns it returns to dry-run', async () => {
  await setup({ props: { rule: savedRule() } });
  assert.equal($('h2').textContent, 'Edit rule: Disk guard');
  assert.equal($('input[name="wizard-trigger"]:checked').value !== undefined, true);
  assert.equal($('#wizard-percent').value, '90');
  await next();
  await next();
  assert.equal($('#wizard-op').value, 'images.prune');
  assert.equal($('#wizard-param-mode').value, 'safe');
  assert.equal($('#wizard-message').value, 'check it');
  await next();
  assert.equal($('#wizard-name').value, 'Disk guard');
  assert.equal($('#wizard-cooldown').value, '900');
  assert.match(text(section('Guards and review')), /Changing what a live rule does puts it back into dry-run\./);
  assert.doesNotMatch(text(section('Guards and review')), /New rules start in dry-run/);

  await fill('wizard-name', 'Disk guard 2');
  button('Save changes').click();
  await settle();
  assert.equal(posts().length, 0);
  const puts = api.callsTo('PUT', '/api/automation/rules/3');
  assert.equal(puts.length, 1);
  assert.equal(puts[0].json.name, 'Disk guard 2');
  assert.equal(puts[0].json.trigger_params.percent, 90);
  assert.equal(sharedState.toast.title, 'Rule saved');
  assert.equal(sharedState.toast.message, 'Disk guard 2');
});

test('RuleWizard shows the notice the server returns when saving', async () => {
  await setup({ props: { rule: savedRule({ dry_run: true }) }, routes: { 'PUT /api/automation/rules/:id': { body: { notice: 'The rule is back in dry-run.' } } } });
  for (let i = 0; i < 3; i += 1) await next();
  assert.doesNotMatch(text(section('Guards and review')), /puts it back into dry-run/, 'a rule already in dry-run needs no warning');
  button('Save changes').click();
  await settle();
  assert.equal(sharedState.toast.message, 'The rule is back in dry-run.');
});

test('RuleWizard starts from a template: values filled in and the rule enabled', async () => {
  await setup({
    props: { template: { rule: { name: 'Restart unhealthy', enabled: false, trigger_type: 'unhealthy_for', trigger_params: { minutes: 7 }, scope: { env: 'staging' }, op_id: 'container.restart', params: { container: '{{container}}' } } } },
  });
  assert.equal($('h2').textContent, 'New automation rule');
  assert.equal($('#wizard-minutes').value, '7');
  await next();
  assert.equal($('#wizard-env').value, 'staging');
  await next();
  assert.equal($('#wizard-op').value, 'container.restart');
  await next();
  assert.equal($('#wizard-name').value, 'Restart unhealthy');
  assert.equal($$('.au-check input[type="checkbox"]', section('Guards and review')).at(-1).checked, true, 'a template-based rule is enabled');
});

test('RuleWizard backtest is available once the trigger and scope are valid', async () => {
  await setup();
  await next();
  await fill('wizard-regex', '([');
  await next();
  assert.equal(current(), 'Scope');
  await fill('wizard-regex', '^web');
  await next();
  await fill('wizard-op', 'system.ping');
  await next();
  const run = () => $$('button').find((b) => b.textContent.trim() === 'Run backtest');
  assert.equal(run().disabled, false);
  run().click();
  await settle();
  const calls = api.callsTo('POST', '/api/automation/backtest');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].json.trigger_type, 'unhealthy_for');
  assert.equal(calls[0].json.days, 7);
  assert.deepEqual(calls[0].json.scope, { container_regex: '^web' });
});


test('RuleWizard backtest is held back, with a hint, while the trigger has a mistake', async () => {
  await setup();
  await next();
  await next();
  await fill('wizard-op', 'system.ping');
  await next();
  const run = () => $$('button').find((b) => b.textContent.trim() === 'Run backtest');
  assert.equal(run().disabled, false);
  await back();
  await back();
  await back();
  await fill('wizard-minutes', '0');
  assert.equal(run().disabled, true);
  assert.match(text(section('Guards and review')), /Fix the highlighted fields first; the backtest needs a valid trigger and scope\./);
  await fill('wizard-minutes', '2');
  assert.equal(run().disabled, false);
});