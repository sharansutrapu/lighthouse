import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import AutomationView from '../../../src/features/automation/AutomationView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, operations, press, settle, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;
let router;

const rule = { id: 7, name: 'Restart web', status: 'live', enabled: true, dry_run: false, trigger_type: 'oom', trigger_params: {}, scope: {}, op_id: 'system.ping', params: {}, cooldown_seconds: 300, max_attempts_per_hour: 3, breaker_threshold: 3, owner_can_run: true };

async function setup({ path = '/automation', routes = {}, admin = false } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] });
  sharedState.currentUser = { id: 1, is_admin: admin };
  api = mockApi({
    'GET /api/operations': { body: operations() },
    'GET /api/automation/rules': { body: [rule] },
    'GET /api/automation/templates': { body: [] },
    'GET /api/schedules': { body: [] },
    'GET /api/maintenance-windows': { body: [] },
    'GET /api/maintenance-windows/active': { body: [] },
    'GET /api/automation/log': { body: [] },
    ...routes,
  });
  router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/automation', component: AutomationView }] });
  router.push(path);
  await router.isReady();
  wrapper = mount(AutomationView, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}
const tabs = () => $$('[role="tab"]');
const tab = (label) => tabs().find((t) => t.textContent.trim() === label);
const selected = () => tabs().filter((t) => t.getAttribute('aria-selected') === 'true').map((t) => t.textContent.trim());
const tabOfRoute = () => router.currentRoute.value.query.tab;

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('AutomationView shows the page title and four tabs, starting on Rules', async () => {
  await setup();
  assert.equal($('h1').textContent, 'Automation');
  assert.deepEqual(tabs().map((t) => t.textContent.trim()), ['Rules', 'Schedules', 'Maintenance', 'Log']);
  assert.equal($('[role="tablist"]').getAttribute('aria-label'), 'Automation');
  assert.deepEqual(selected(), ['Rules']);
  assert.match(text($('[role="tabpanel"]')), /A rule says “when this happens, do that safely”/);
  assert.equal(api.callsTo('GET', '/api/operations').length, 1);
});

test('AutomationView wires each tab to its panel for assistive technology', async () => {
  await setup();
  const panel = $('[role="tabpanel"]');
  assert.equal(panel.id, 'au-panel-rules');
  assert.equal(panel.getAttribute('aria-labelledby'), 'au-tab-rules');
  assert.equal(tab('Rules').getAttribute('aria-controls'), 'au-panel-rules');
  assert.equal(tab('Rules').getAttribute('tabindex'), '0');
  assert.equal(tab('Log').getAttribute('tabindex'), '-1', 'only the current tab is in the tab order');
  assert.equal(tab('Log').id, 'au-tab-log');
});

test('AutomationView opens the tab named in the address, and falls back to Rules for an unknown one', async () => {
  await setup({ path: '/automation?tab=schedules' });
  assert.deepEqual(selected(), ['Schedules']);
  assert.match(text($('[role="tabpanel"]')), /A schedule runs one operation on a timetable/);
  assert.equal(api.callsTo('GET', '/api/schedules').length, 1);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ path: '/automation?tab=bogus' });
  assert.deepEqual(selected(), ['Rules']);
});

test('AutomationView switches tab on click, keeping other query parameters, and does not reload an open tab', async () => {
  await setup({ path: '/automation?x=1' });
  tab('Maintenance').click();
  await settle();
  assert.equal(tabOfRoute(), 'maintenance');
  assert.equal(router.currentRoute.value.query.x, '1');
  assert.deepEqual(selected(), ['Maintenance']);
  assert.match(text($('[role="tabpanel"]')), /A maintenance window is a period/);

  const before = router.currentRoute.value.fullPath;
  tab('Maintenance').click();
  await settle();
  assert.equal(router.currentRoute.value.fullPath, before);
  assert.equal(api.callsTo('GET', '/api/maintenance-windows/active').length, 1, 'clicking the current tab does nothing');
});

test('AutomationView moves between tabs with the arrow keys, Home and End, wrapping around', async () => {
  await setup();
  const list = $('[role="tablist"]');
  let event = press(tab('Rules'), 'ArrowRight');
  await settle();
  assert.equal(event.defaultPrevented, true);
  assert.equal(tabOfRoute(), 'schedules');
  assert.equal(document.activeElement.id, 'au-tab-schedules', 'focus follows the selection');

  press(list, 'ArrowLeft');
  await settle();
  assert.equal(tabOfRoute(), 'rules');
  press(list, 'ArrowLeft');
  await settle();
  assert.equal(tabOfRoute(), 'log', 'wraps from the first to the last');
  press(list, 'ArrowRight');
  await settle();
  assert.equal(tabOfRoute(), 'rules', 'and from the last to the first');

  press(list, 'End');
  await settle();
  assert.equal(tabOfRoute(), 'log');
  press(list, 'Home');
  await settle();
  assert.equal(tabOfRoute(), 'rules');

  event = press(list, 'a');
  assert.equal(event.defaultPrevented, false, 'other keys are left alone');
  assert.equal(tabOfRoute(), 'rules');
});

test('AutomationView loads the operations once and shows a retry when they cannot be loaded', async () => {
  for (const [route, message] of [
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'GET /api/operations': route } });
    const callout = $('.au-callout.warn[role="alert"]');
    assert.match(callout.textContent, new RegExp(`Could not load the list of operations \\(${message}\\)`));
    assert.match(callout.textContent, /rules and schedules cannot be created until it loads/);
    assert.ok($('[role="tabpanel"]'), 'the rest of the page still works');
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }

  let attempt = 0;
  await setup({ routes: { 'GET /api/operations': () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: operations() }) } });
  assert.ok($('.au-callout.warn'));
  button('Try again').click();
  await settle();
  assert.equal($('.au-callout.warn'), null);
  assert.equal(api.callsTo('GET', '/api/operations').length, 2);
});

test('AutomationView tolerates an empty operations reply', async () => {
  await setup({ routes: { 'GET /api/operations': { status: 200, text: 'null', headers: {} } } });
  assert.equal($('.au-callout.warn'), null);
  assert.ok($('[role="tabpanel"]'));
});

test('AutomationView passes the operations to the tabs, so schedules can use them', async () => {
  await setup({ path: '/automation?tab=schedules' });
  button('New schedule').click();
  await settle();
  assert.deepEqual($$('#sched-op optgroup').map((g) => g.label), ['Containers', 'Images', 'Stacks']);
});

test('AutomationView shows administrators the controls only they have', async () => {
  await setup({ path: '/automation?tab=maintenance', admin: false });
  assert.equal(button('New window'), undefined);
  assert.match(text(), /Only administrators can create or change maintenance windows/);
  assert.equal(api.callsTo('GET', '/api/maintenance-windows/active').length, 1);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ path: '/automation?tab=maintenance', admin: true });
  assert.ok(button('New window'));
  assert.equal(api.callsTo('GET', '/api/maintenance-windows').length, 1);
});

test('AutomationView follows a user who becomes an administrator after the page opened', async () => {
  await setup({ path: '/automation?tab=maintenance', admin: false });
  assert.equal(button('New window'), undefined);
  sharedState.currentUser = { id: 1, is_admin: true };
  await settle();
  assert.ok(button('New window'));
});

test('AutomationView opens the log filtered on a rule when its Log button is used', async () => {
  await setup({ routes: { 'GET /api/automation/log': { body: [] } } });
  button('Log', $('[role="listitem"]')).click();
  await settle();
  assert.equal(tabOfRoute(), 'log');
  assert.deepEqual(selected(), ['Log']);
  assert.equal($('#log-rule').value, '7');
  assert.equal(api.callsTo('GET', '/api/automation/log').at(-1).query.rule_id, '7');
});

test('AutomationView forgets the rule filter once the user visits another tab', async () => {
  await setup();
  button('Log', $('[role="listitem"]')).click();
  await settle();
  assert.equal($('#log-rule').value, '7');
  tab('Schedules').click();
  await settle();
  tab('Log').click();
  await settle();
  assert.equal($('#log-rule').value, '');
  assert.equal(api.callsTo('GET', '/api/automation/log').at(-1).query.rule_id, undefined);
});

test('AutomationView keeps the log filter when the Log tab is reselected right away', async () => {
  await setup();
  button('Log', $('[role="listitem"]')).click();
  await settle();
  tab('Log').click();
  await settle();
  assert.equal($('#log-rule').value, '7');
});

test('AutomationView removes the previous tab\'s timers: only the open tab polls', async () => {
  await setup();
  tab('Schedules').click();
  await settle();
  const rulesBefore = api.callsTo('GET', '/api/automation/rules').length;
  const schedulesBefore = api.callsTo('GET', '/api/schedules').length;
  mock.timers.tick(30000);
  await settle();
  assert.equal(api.callsTo('GET', '/api/automation/rules').length, rulesBefore, 'the Rules tab no longer polls');
  assert.equal(api.callsTo('GET', '/api/schedules').length, schedulesBefore + 1);
});

test('AutomationView ignores an operations answer that arrives while it is being left', async () => {
  const gate = deferred();
  await setup({ routes: { 'GET /api/operations': async () => { await gate.promise; return { body: operations() }; } } });
  wrapper.unmount();
  wrapper = null;
  gate.resolve();
  await settle();
  assert.equal(document.querySelector('.au-callout'), null);
});
