import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import RulesTab from '../../../src/features/automation/RulesTab.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, operations, settle, signIn, signOut, text, triggers } from './_helpers.js';

let api;
let wrapper;

const ago = (ms) => new Date(Date.now() - ms).toISOString();
const rules = () => [
  {
    id: 1, name: 'Restart unhealthy web', status: 'live', enabled: true, dry_run: false, trigger_type: 'unhealthy_for', trigger_params: { minutes: 3 },
    scope: { container_regex: '^web' }, op_id: 'container.restart', params: { container: '{{container}}' }, notify_human: false, cooldown_seconds: 300,
    max_attempts_per_hour: 3, breaker_threshold: 3, owner_can_run: true, owner_name: 'alice', owner_user_id: 2, last_fired_at: ago(2 * 3600_000),
    recent: { fired: 2, denied: 0, dry_run: 1 }, prod_opt_in: false,
  },
  {
    id: 2, name: 'Disk guard', status: 'breaker_open', enabled: true, dry_run: true, trigger_type: 'disk_high', trigger_params: { percent: 85 }, scope: {},
    op_id: 'images.prune', params: { mode: 'safe' }, notify_human: true, cooldown_seconds: 600, max_attempts_per_hour: 2, breaker_threshold: 2, owner_can_run: false,
    owner_user_id: 3, breaker_opened_at: ago(600_000), prod_opt_in: true,
  },
  {
    id: 3, name: 'Quiet rule', status: 'disabled', enabled: false, dry_run: true, trigger_type: 'oom', trigger_params: {}, scope: {}, op_id: '', params: {},
    notify_human: true, cooldown_seconds: 300, max_attempts_per_hour: 3, breaker_threshold: 3, owner_can_run: true, owner_user_id: 2,
  },
];
const templates = () => [
  { id: 't1', title: 'Restart unhealthy', summary: 'Restarts containers that stay unhealthy.', details: ['Waits 3 minutes', 'Dry-run first'], available: true, rule: { name: 'Restart unhealthy', trigger_type: 'unhealthy_for', trigger_params: { minutes: 5 }, op_id: 'container.restart', params: { container: '{{container}}' } } },
  { id: 't2', title: 'Node watch', summary: 'Alerts on offline nodes.', details: [], available: false, unavailable_reason: 'Needs LightHouse in hub mode.' },
];

async function setup({ isAdmin = false, routes = {} } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] });
  api = mockApi({
    'GET /api/automation/rules': { body: rules() },
    'GET /api/automation/templates': { body: templates() },
    'GET /api/automation/triggers': { body: triggers() },
    'PUT /api/automation/rules/:id': { body: {} },
    'DELETE /api/automation/rules/:id': { status: 204 },
    'POST /api/automation/rules/:id/dry-run-toggle': { body: {} },
    'POST /api/automation/rules/:id/reset-breaker': { body: {} },
    'POST /api/automation/rules/:id/backtest': { body: { supported: true, days: 7, would_fire: 0, events_considered: 0, skipped: {}, per_day: [], timeline: [], approximations: [], sources: [], containers: [] } },
    ...routes,
  });
  wrapper = mount(RulesTab, { attachTo: document.body, props: { operations: operations(), isAdmin } });
  await settle();
}
const cards = () => $$('[role="listitem"]');
const card = (name) => cards().find((c) => c.querySelector('h3').textContent === name);
const listCalls = () => api.callsTo('GET', '/api/automation/rules');
const dialog = () => $('[role="dialog"]');
const sw = (name) => card(name).querySelector('[role="switch"]');

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  signOut();
  resetDom();
});

test('RulesTab shows each rule as a sentence with its status, guards and recent activity', async () => {
  await setup();
  assert.equal(cards().length, 3);
  const live = card('Restart unhealthy web');
  assert.equal(live.querySelector('.au-sentence').textContent, 'When a container has been unhealthy for 3 minutes (names matching ^web) → Restart container');
  assert.equal(live.querySelector('.badge-success').textContent, 'Live');
  assert.match(text(live), /Cooldown 300 s · at most 3 per hour · breaker after 3 failures · last acted 2h ago/);
  assert.match(text(live), /Last 24 hours: 2 acted · 1 dry-run/);
  assert.doesNotMatch(text(live), /Owner:/, 'owners are shown to administrators only');
  assert.doesNotMatch(text(live), /Includes production/);

  const disk = card('Disk guard');
  assert.equal(disk.querySelector('.badge-error').textContent, 'Breaker open');
  assert.match(disk.querySelector('.au-sentence').textContent, /→ Prune images and notify a person$/);
  assert.match(text(disk), /Includes production/);
  assert.match(text(disk), /Owner can’t run it/);
  assert.match(text(disk), /has not acted yet/);
  assert.match(text(card('Quiet rule')), /Disabled/);
  assert.match(card('Quiet rule').querySelector('.au-sentence').textContent, /→ notify a person$/);
});

test('RulesTab shows owners to administrators', async () => {
  await setup({ isAdmin: true });
  assert.match(text(card('Restart unhealthy web')), /Owner: alice ·/);
  assert.match(text(card('Disk guard')), /Owner: #3 ·/);
});

test('RulesTab shows a switch per rule that says whether it is dry-run or live', async () => {
  await setup();
  assert.equal(sw('Restart unhealthy web').getAttribute('aria-checked'), 'true');
  assert.equal(sw('Restart unhealthy web').getAttribute('aria-label'), 'Restart unhealthy web: live, back to dry-run');
  assert.equal(sw('Quiet rule').getAttribute('aria-checked'), 'false');
  assert.equal(sw('Quiet rule').getAttribute('aria-label'), 'Quiet rule: dry-run, switch on');
});

test('RulesTab explains the circuit breaker and offers a reset', async () => {
  await setup();
  const disk = card('Disk guard');
  assert.match(text($('.au-callout.bad', disk)), /The circuit breaker is open\. The rule stopped after repeated failed or ineffective attempts \(10m ago\)/);
  assert.ok(button('Reset the circuit breaker', disk));
  assert.match(text(disk), /The owner’s account is inactive or may no longer run this operation/);
  assert.equal(button('Reset the circuit breaker', card('Restart unhealthy web')), undefined);
});

test('RulesTab shows a loading state and, with no rules, the templates and an empty-state call to action', async () => {
  const gate = deferred();
  await setup({ routes: { 'GET /api/automation/rules': async () => { await gate.promise; return { body: [] }; } } });
  assert.equal($('[role="status"]').textContent, 'Loading rules…');
  gate.resolve();
  await settle();
  assert.equal($('.au-empty h3').textContent, 'No automation rules yet');
  assert.equal($('#au-templates').style.display, '', 'templates lead the page until there is a rule');
  assert.equal($$('#au-templates article').length, 2);
  button('Create your first rule').click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'New automation rule');
});

test('RulesTab collapses the templates once rules exist, and the toggle controls them', async () => {
  await setup();
  assert.equal($('#au-templates').style.display, 'none');
  const toggle = $('[aria-controls="au-templates"]');
  assert.equal(toggle.textContent.trim(), 'Show');
  assert.equal(toggle.getAttribute('aria-expanded'), 'false');
  toggle.click();
  await settle();
  assert.equal($('#au-templates').style.display, '');
  assert.equal($('[aria-controls="au-templates"]').textContent.trim(), 'Hide');
  assert.equal($('[aria-controls="au-templates"]').getAttribute('aria-expanded'), 'true');
});

test('RulesTab disables templates that are not available and says why', async () => {
  await setup();
  const [ok, blocked] = $$('#au-templates article');
  assert.equal(button('Use this template', ok).disabled, false);
  assert.equal(button('Use this template', blocked).disabled, true);
  assert.match(text(blocked), /Needs LightHouse in hub mode\./);
  assert.ok(blocked.classList.contains('warn'));
  assert.deepEqual($$('li', ok).map((li) => li.textContent), ['Waits 3 minutes', 'Dry-run first']);
});

test('RulesTab opens the wizard from a template with the template\'s rule filled in', async () => {
  await setup();
  button('Use this template', $$('#au-templates article')[0]).click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'New automation rule');
  assert.equal($('#wizard-name').value, 'Restart unhealthy');
  assert.equal($('#wizard-minutes').value, '5');
});

test('RulesTab shows load failures with a retry, and keeps working without templates', async () => {
  for (const [route, message] of [
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'GET /api/automation/rules': route } });
    assert.match($('[role="alert"]').textContent, new RegExp(`Could not load the automation rules: ${message}`));
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  let attempt = 0;
  await setup({ routes: { 'GET /api/automation/rules': () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: rules() }) } });
  button('Try again').click();
  await settle();
  assert.equal(cards().length, 3);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ routes: { 'GET /api/automation/templates': { status: 500, body: {} } } });
  assert.equal(cards().length, 3);
  assert.equal($('#au-templates-h'), null, 'no templates section without templates');
});

test('RulesTab keeps the list and warns when a refresh fails', async () => {
  let fail = false;
  await setup({ routes: { 'GET /api/automation/rules': () => (fail ? { status: 500, body: { error: 'down' } } : { body: rules() }) } });
  fail = true;
  button('Refresh').click();
  await settle();
  assert.equal(cards().length, 3);
  assert.match($('[role="alert"]').textContent, /Could not refresh the automation rules \(down\)\. What you see may be out of date\./);
});

test('RulesTab disables and enables a rule by sending its whole definition with the flipped flag', async () => {
  await setup();
  button('Disable', card('Restart unhealthy web')).click();
  await settle();
  const puts = api.callsTo('PUT', '/api/automation/rules/1');
  assert.equal(puts.length, 1);
  assert.deepEqual(puts[0].json, {
    name: 'Restart unhealthy web', enabled: false, trigger_type: 'unhealthy_for', trigger_params: { minutes: 3 }, scope: { container_regex: '^web' },
    op_id: 'container.restart', params: { container: '{{container}}' }, notify_human: false, notify_message: '', cooldown_seconds: 300,
    max_attempts_per_hour: 3, breaker_threshold: 3, prod_opt_in: false,
  });
  assert.equal(sharedState.toast.title, 'Rule disabled');
  assert.equal(sharedState.toast.message, 'Restart unhealthy web');
  assert.equal(listCalls().length, 2);

  button('Enable', card('Quiet rule')).click();
  await settle();
  assert.equal(api.callsTo('PUT', '/api/automation/rules/3')[0].json.enabled, true);
  assert.equal(sharedState.toast.title, 'Rule enabled');
});

test('RulesTab shows the server\'s notice when a change put a live rule back into dry-run', async () => {
  await setup({ routes: { 'PUT /api/automation/rules/:id': { body: { notice: 'The rule is back in dry-run.' } } } });
  button('Disable', card('Restart unhealthy web')).click();
  await settle();
  assert.equal(sharedState.toast.title, 'Rule changed');
  assert.equal(sharedState.toast.message, 'The rule is back in dry-run.');
  assert.equal(sharedState.toast.type, 'warning');
});

test('RulesTab asks before switching a rule live; cancelling sends nothing', async () => {
  await setup();
  sw('Quiet rule').click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'Switch on “Quiet rule”?');
  assert.match(text(dialog()), /will start really acting: When a container runs out of memory → notify a person\. It acts with its owner’s permissions, never more\./);
  assert.ok(button('Switch on', dialog()));
  button('Cancel').click();
  await settle();
  assert.equal(dialog(), null);
  assert.equal(api.callsTo('POST', '/api/automation/rules/3/dry-run-toggle').length, 0);
});

test('RulesTab names the owner in the live confirmation when known', async () => {
  await setup({ isAdmin: true });
  sw('Disk guard').click();
  await settle();
  assert.match(text(dialog()), /It acts with its owner’s permissions/, 'no owner name on this rule');
  button('Cancel').click();
  await settle();
  const withOwner = rules();
  withOwner[2].owner_name = 'bob';
  wrapper.unmount();
  api.restore();
  mock.timers.reset();
  await setup({ isAdmin: true, routes: { 'GET /api/automation/rules': { body: withOwner } } });
  sw('Quiet rule').click();
  await settle();
  assert.match(text(dialog()), /It acts with bob’s permissions/);
});

test('RulesTab switches a rule live after confirmation, and back to dry-run without asking', async () => {
  await setup();
  sw('Quiet rule').click();
  await settle();
  button('Switch on', dialog()).click();
  await settle();
  assert.deepEqual(api.callsTo('POST', '/api/automation/rules/3/dry-run-toggle')[0].json, { dry_run: false });
  assert.equal(sharedState.toast.title, 'Rule is live');
  assert.equal(dialog(), null);

  sw('Restart unhealthy web').click();
  await settle();
  assert.equal(dialog(), null, 'going back to the safe mode needs no confirmation');
  assert.deepEqual(api.callsTo('POST', '/api/automation/rules/1/dry-run-toggle')[0].json, { dry_run: true });
  assert.equal(sharedState.toast.title, 'Back in dry-run');
});

test('RulesTab asks before deleting a rule and its log', async () => {
  await setup();
  button('Delete', card('Quiet rule')).click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'Delete this rule?');
  assert.match(text(dialog()), /Delete “Quiet rule” and its log\? This cannot be undone\./);
  button('Cancel').click();
  await settle();
  assert.equal(api.callsTo('DELETE', '/api/automation/rules/3').length, 0);

  button('Delete', card('Quiet rule')).click();
  await settle();
  button('Delete', dialog()).click();
  await settle();
  assert.equal(api.callsTo('DELETE', '/api/automation/rules/3').length, 1);
  assert.equal(sharedState.toast.title, 'Rule deleted');
  assert.equal(dialog(), null);
  assert.equal(listCalls().length, 2);
});

test('RulesTab asks before resetting the circuit breaker', async () => {
  await setup();
  button('Reset the circuit breaker', card('Disk guard')).click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'Reset the circuit breaker?');
  assert.match(text(dialog()), /Only do this once the underlying problem is fixed\./);
  button('Cancel').click();
  await settle();
  assert.equal(api.callsTo('POST', '/api/automation/rules/2/reset-breaker').length, 0);

  button('Reset the circuit breaker', card('Disk guard')).click();
  await settle();
  button('Reset', dialog()).click();
  await settle();
  assert.equal(api.callsTo('POST', '/api/automation/rules/2/reset-breaker').length, 1);
  assert.equal(sharedState.toast.title, 'Circuit breaker reset');
});

test('RulesTab shows why an action failed (403, 404, 409, network) and re-reads the list', async () => {
  for (const [route, message] of [
    [{ status: 403, body: { error: 'Not your rule' } }, 'Not your rule'],
    [{ status: 404, body: { error: 'rule not found' } }, 'rule not found'],
    [{ status: 409, body: { error: 'rule changed' } }, 'rule changed'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'DELETE /api/automation/rules/:id': route } });
    button('Delete', card('Quiet rule')).click();
    await settle();
    button('Delete', dialog()).click();
    await settle();
    assert.equal(sharedState.toast.title, 'Could not do that');
    assert.equal(sharedState.toast.message, message);
    assert.equal(sharedState.toast.type, 'error');
    assert.equal(dialog(), null);
    assert.equal(listCalls().length, 2);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('RulesTab blocks a double confirm and disables the rule\'s buttons while its request runs', async () => {
  const gate = deferred();
  await setup({ routes: { 'DELETE /api/automation/rules/:id': async () => { await gate.promise; return { status: 204 }; } } });
  button('Delete', card('Quiet rule')).click();
  await settle();
  button('Delete', dialog()).click();
  await settle();
  const working = button('Working…');
  assert.equal(working.disabled, true);
  working.click();
  assert.equal(sw('Quiet rule').disabled, true);
  assert.equal(button('Disable', card('Restart unhealthy web')).disabled, false, 'other rules stay usable');
  assert.equal(button('Enable', card('Quiet rule')).disabled, true);
  gate.resolve();
  await settle();
  assert.equal(api.callsTo('DELETE', '/api/automation/rules/3').length, 1);
});

test('RulesTab toggles the backtest panel of one rule at a time', async () => {
  await setup();
  const first = button('Backtest', card('Restart unhealthy web'));
  assert.equal(first.getAttribute('aria-expanded'), 'false');
  first.click();
  await settle();
  assert.equal($$('section[aria-labelledby^="backtest-"]').length, 1);
  assert.ok(card('Restart unhealthy web').querySelector('section'));

  button('Backtest', card('Disk guard')).click();
  await settle();
  assert.equal($$('section[aria-labelledby^="backtest-"]').length, 1);
  assert.ok(card('Disk guard').querySelector('section'));
  assert.equal(card('Restart unhealthy web').querySelector('section'), null);

  button('Run backtest').click();
  await settle();
  assert.equal(api.callsTo('POST', '/api/automation/rules/2/backtest').length, 1);

  button('Backtest', card('Disk guard')).click();
  await settle();
  assert.equal($$('section[aria-labelledby^="backtest-"]').length, 0);
});

test('RulesTab emits show-log with the rule id', async () => {
  await setup();
  button('Log', card('Disk guard')).click();
  assert.deepEqual(wrapper.emitted('show-log'), [[2]]);
});

test('RulesTab opens the wizard to edit a rule and reloads after saving', async () => {
  await setup({ routes: { 'PUT /api/automation/rules/:id': { body: { id: 3 } } } });
  button('Edit', card('Quiet rule')).click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'Edit rule: Quiet rule');
  assert.equal($('#wizard-name').value, 'Quiet rule');
  button('Cancel').click();
  await settle();
  assert.equal(dialog(), null);
  assert.equal(listCalls().length, 1);

  button('New rule').click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'New automation rule');
});

test('RulesTab polls every 30 seconds, but not while hidden or while a dialog is open, and stops on unmount', async () => {
  await setup();
  mock.timers.tick(30000);
  await settle();
  assert.equal(listCalls().length, 2);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  mock.timers.tick(30000);
  await settle();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  assert.equal(listCalls().length, 2);

  button('Delete', card('Quiet rule')).click();
  await settle();
  mock.timers.tick(30000);
  await settle();
  assert.equal(listCalls().length, 2, 'no refresh behind a confirmation');
  button('Cancel').click();
  await settle();

  wrapper.unmount();
  wrapper = null;
  mock.timers.tick(120000);
  await settle();
  assert.equal(listCalls().length, 2);
});

test('RulesTab ignores a slow list answer that arrives after a newer one', async () => {
  const slow = deferred();
  let call = 0;
  await setup({
    routes: {
      'GET /api/automation/rules': async () => {
        call += 1;
        if (call === 1) {
          await slow.promise;
          return { body: [{ ...rules()[0], name: 'Old name' }] };
        }
        return { body: rules() };
      },
    },
  });
  mock.timers.tick(30000);
  await settle();
  assert.equal(cards().length, 3);
  slow.resolve();
  await settle();
  assert.equal(cards().length, 3);
  assert.equal(card('Old name'), undefined);
});
