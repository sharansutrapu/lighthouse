import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import SchedulesTab from '../../../src/features/automation/SchedulesTab.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, operations, settle, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;

const hours = (h) => new Date(Date.now() + h * 3600_000).toISOString();
const schedules = () => [
  {
    id: 1, name: 'Nightly restart', enabled: true, running: false, cron_expr: '0 3 * * *', description: 'At 03:00 every day', timezone: 'UTC',
    op_id: 'container.restart', op_title: 'Restart container', params: { container: 'web' }, next_run_at: hours(5), last_run_at: hours(-3),
    last_status: 'succeeded', last_message: 'Restarted web', missed_run_policy: 'skip', owner_name: 'alice', owner_user_id: 2, notify_on_failure: true, skip_if_unhealthy: false,
  },
  {
    id: 2, name: 'Weekly prune', enabled: false, running: false, cron_expr: '0 2 * * 0', timezone: 'Europe/Paris', op_id: 'images.prune', params: { mode: 'safe' },
    last_status: 'failed', missed_run_policy: 'run_once', owner_user_id: 3, notify_on_failure: false, skip_if_unhealthy: false,
  },
  { id: 3, name: 'Busy one', enabled: true, running: true, cron_expr: '*/5 * * * *', timezone: 'UTC', op_id: 'system.ping', params: {}, missed_run_policy: 'skip' },
];

async function setup({ isAdmin = false, routes = {} } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] });
  api = mockApi({
    'GET /api/schedules': { body: schedules() },
    'PUT /api/schedules/:id': { body: {} },
    'DELETE /api/schedules/:id': { status: 204 },
    'POST /api/schedules/:id/run-now': { body: { run: { status: 'succeeded', message: 'ok' }, plan: 'Restarted web' } },
    'GET /api/schedules/preview': { body: { description: 'x', next: [] } },
    ...routes,
  });
  wrapper = mount(SchedulesTab, { attachTo: document.body, props: { operations: operations(), isAdmin } });
  await settle();
}
const cards = () => $$('[role="listitem"]');
const card = (name) => cards().find((c) => c.querySelector('h3').textContent === name);
const listCalls = () => api.callsTo('GET', '/api/schedules');
const dialog = () => $('[role="dialog"]');

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  signOut();
  resetDom();
});

test('SchedulesTab lists schedules with their timetable, operation, next run and last result', async () => {
  await setup();
  assert.equal(cards().length, 3);
  const nightly = text(card('Nightly restart'));
  assert.match(nightly, /At 03:00 every day \(UTC, 0 3 \* \* \*\)/);
  assert.match(nightly, /Restart container · container: web/);
  assert.match(nightly, /Next run .* UTC \(in 5h\)/);
  assert.match(nightly, /last run 3h ago/);
  assert.match(nightly, /skips runs missed during a downtime/);
  assert.match(nightly, /Last result: Restarted web/);
  assert.doesNotMatch(nightly, /owner alice/, 'owners are shown to administrators only');
  assert.equal(card('Nightly restart').querySelector('.badge-success').textContent, 'Succeeded');

  const weekly = card('Weekly prune');
  assert.match(text(weekly), /0 2 \* \* 0 \(Europe\/Paris, 0 2 \* \* 0\)/, 'falls back to the expression without a description');
  assert.match(text(weekly), /Not scheduled while disabled/);
  assert.match(text(weekly), /runs once after a downtime/);
  assert.equal(weekly.querySelector('.badge-dim').textContent, 'Disabled');
  assert.ok(weekly.querySelector('.badge-error'));
  assert.equal(text(card('Busy one')).includes('Running'), true);
  assert.match(text(card('Busy one')), /Calculating the next run…/);
});

test('SchedulesTab shows owners to administrators', async () => {
  await setup({ isAdmin: true });
  assert.match(text(card('Nightly restart')), /owner alice/);
  assert.match(text(card('Weekly prune')), /owner #3/);
});

test('SchedulesTab has a switch per schedule that reports its state', async () => {
  await setup();
  const on = card('Nightly restart').querySelector('[role="switch"]');
  assert.equal(on.getAttribute('aria-checked'), 'true');
  assert.equal(on.getAttribute('aria-label'), 'Nightly restart: enabled');
  const off = card('Weekly prune').querySelector('[role="switch"]');
  assert.equal(off.getAttribute('aria-checked'), 'false');
  assert.equal(off.getAttribute('aria-label'), 'Weekly prune: disabled');
});

test('SchedulesTab shows a loading state and an empty state', async () => {
  const gate = deferred();
  await setup({ routes: { 'GET /api/schedules': async () => { await gate.promise; return { body: [] }; } } });
  assert.equal($('[role="status"]').textContent, 'Loading schedules…');
  gate.resolve();
  await settle();
  assert.equal($('.au-empty h3').textContent, 'No schedules yet');
  button('Create a schedule').click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'New schedule');
});

test('SchedulesTab shows load failures with a way to retry', async () => {
  for (const [route, message] of [
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'GET /api/schedules': route } });
    assert.match($('[role="alert"]').textContent, new RegExp(`Could not load the schedules: ${message}`));
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  let attempt = 0;
  await setup({ routes: { 'GET /api/schedules': () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: schedules() }) } });
  button('Try again').click();
  await settle();
  assert.equal(cards().length, 3);
});

test('SchedulesTab keeps the list and warns when a refresh fails', async () => {
  let fail = false;
  await setup({ routes: { 'GET /api/schedules': () => (fail ? { status: 500, body: { error: 'down' } } : { body: schedules() }) } });
  fail = true;
  button('Refresh').click();
  await settle();
  assert.equal(cards().length, 3);
  assert.match($('[role="alert"]').textContent, /Could not refresh the schedules \(down\)\. What you see may be out of date\./);
});

test('SchedulesTab switches a schedule on or off by sending its whole definition with the flipped flag', async () => {
  await setup();
  card('Nightly restart').querySelector('[role="switch"]').click();
  await settle();
  const puts = api.callsTo('PUT', '/api/schedules/1');
  assert.equal(puts.length, 1);
  assert.deepEqual(puts[0].json, {
    name: 'Nightly restart', enabled: false, cron_expr: '0 3 * * *', timezone: 'UTC', op_id: 'container.restart', params: { container: 'web' },
    skip_if_unhealthy: false, missed_run_policy: 'skip', notify_on_failure: true,
  });
  assert.equal(listCalls().length, 2, 'the list is reloaded');

  card('Weekly prune').querySelector('[role="switch"]').click();
  await settle();
  assert.equal(api.callsTo('PUT', '/api/schedules/2')[0].json.enabled, true);
});

test('SchedulesTab says why a switch failed (403, 409, network) and re-reads the list', async () => {
  for (const [route, message] of [
    [{ status: 403, body: { error: 'You may not run this operation' } }, 'You may not run this operation'],
    [{ status: 409, body: { error: 'schedule changed elsewhere' } }, 'schedule changed elsewhere'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'PUT /api/schedules/:id': route } });
    card('Nightly restart').querySelector('[role="switch"]').click();
    await settle();
    assert.equal(sharedState.toast.title, 'Could not do that');
    assert.equal(sharedState.toast.message, message);
    assert.equal(sharedState.toast.type, 'error');
    assert.equal(listCalls().length, 2);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('SchedulesTab disables the switch of a schedule while its change is in flight', async () => {
  const gate = deferred();
  await setup({ routes: { 'PUT /api/schedules/:id': async () => { await gate.promise; return { body: {} }; } } });
  const toggle = card('Nightly restart').querySelector('[role="switch"]');
  toggle.click();
  await settle();
  assert.equal(card('Nightly restart').querySelector('[role="switch"]').disabled, true);
  assert.equal(button('Delete', card('Nightly restart')).disabled, true);
  toggle.click();
  gate.resolve();
  await settle();
  assert.equal(api.callsTo('PUT', '/api/schedules/1').length, 1);
});

test('SchedulesTab runs a dry run straight away and shows the plan', async () => {
  await setup({ routes: { 'POST /api/schedules/:id/run-now': { body: { run: { status: 'dry_run', message: 'would restart' }, plan: 'Would restart web', findings: [{ message: 'Would restart web' }, { message: 'web is unhealthy' }] } } } });
  button('Dry run', card('Nightly restart')).click();
  await settle();
  const runs = api.callsTo('POST', '/api/schedules/1/run-now');
  assert.equal(runs.length, 1);
  assert.deepEqual(runs[0].json, { dry_run: true });
  const result = card('Nightly restart').querySelector('.au-callout');
  assert.match(text(result), /Dry run: Dry-run\. Would restart web/);
  assert.ok(result.classList.contains('good'));
  assert.deepEqual($$('li', result).map((li) => li.textContent), ['web is unhealthy'], 'a finding that repeats the message is not listed again');
  assert.equal(result.getAttribute('aria-live'), 'polite');
});

test('SchedulesTab asks before running for real; cancelling sends nothing', async () => {
  await setup({ isAdmin: true });
  button('Run now', card('Nightly restart')).click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'Run “Nightly restart” now?');
  assert.match(text(dialog()), /runs Restart container right away, as alice, with the same checks as a scheduled run/);
  button('Cancel').click();
  await settle();
  assert.equal(dialog(), null);
  assert.equal(api.callsTo('POST', '/api/schedules/1/run-now').length, 0);
});

test('SchedulesTab runs for real after confirmation and shows the outcome', async () => {
  await setup();
  button('Run now', card('Nightly restart')).click();
  await settle();
  button('Run now', dialog()).click();
  await settle();
  assert.deepEqual(api.callsTo('POST', '/api/schedules/1/run-now')[0].json, { dry_run: false });
  assert.equal(dialog(), null);
  assert.match(text(card('Nightly restart').querySelector('.au-callout')), /Run: Succeeded\. Restarted web/);
  assert.equal(listCalls().length, 2);
});

test('SchedulesTab blocks a second run while one is being started', async () => {
  const gate = deferred();
  await setup({ routes: { 'POST /api/schedules/:id/run-now': async () => { await gate.promise; return { body: { run: { status: 'succeeded' } } }; } } });
  button('Run now', card('Nightly restart')).click();
  await settle();
  button('Run now', dialog()).click();
  await settle();
  const working = button('Working…');
  assert.equal(working.disabled, true);
  working.click();
  gate.resolve();
  await settle();
  assert.equal(api.callsTo('POST', '/api/schedules/1/run-now').length, 1);
});

test('SchedulesTab shows a refused run (denied, blocked) as a failure with its findings', async () => {
  await setup({
    routes: {
      'POST /api/schedules/:id/run-now': { status: 403, body: { run: { status: 'denied', message: 'You may not run this' }, findings: [{ message: 'Permission removed' }] } },
    },
  });
  button('Run now', card('Nightly restart')).click();
  await settle();
  button('Run now', dialog()).click();
  await settle();
  const result = card('Nightly restart').querySelector('.au-callout');
  assert.ok(result.classList.contains('bad'));
  assert.match(text(result), /Run: Denied\. You may not run this/);
  assert.match(text(result), /Permission removed/);
});

test('SchedulesTab explains a run that could not even be requested (500, network)', async () => {
  for (const [route, message] of [
    [{ status: 500, body: { error: 'scheduler stopped' } }, 'scheduler stopped'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'POST /api/schedules/:id/run-now': route } });
    button('Dry run', card('Nightly restart')).click();
    await settle();
    const result = card('Nightly restart').querySelector('.au-callout');
    assert.ok(result.classList.contains('bad'));
    assert.match(text(result), new RegExp(`Could not run it\\. ${message}`));
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('SchedulesTab does not allow starting a schedule that is already running', async () => {
  await setup();
  assert.equal(button('Dry run', card('Busy one')).disabled, true);
  assert.equal(button('Run now', card('Busy one')).disabled, true);
  assert.equal(button('Dry run', card('Nightly restart')).disabled, false);
});

test('SchedulesTab asks before deleting; cancel sends nothing, confirm deletes and reloads', async () => {
  await setup();
  button('Delete', card('Weekly prune')).click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'Delete this schedule?');
  assert.match(text(dialog()), /Delete “Weekly prune”\? It will not run again\./);
  button('Cancel').click();
  await settle();
  assert.equal(api.callsTo('DELETE', '/api/schedules/2').length, 0);

  button('Delete', card('Weekly prune')).click();
  await settle();
  button('Delete', dialog()).click();
  await settle();
  assert.equal(api.callsTo('DELETE', '/api/schedules/2').length, 1);
  assert.equal(sharedState.toast.title, 'Schedule deleted');
  assert.equal(sharedState.toast.message, 'Weekly prune');
  assert.equal(dialog(), null);
  assert.equal(listCalls().length, 2);
});

test('SchedulesTab shows why a delete failed (403, 500, network)', async () => {
  for (const [route, message] of [
    [{ status: 403, body: { error: 'Not yours' } }, 'Not yours'],
    [{ status: 500, body: { error: 'locked' } }, 'locked'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'DELETE /api/schedules/:id': route } });
    button('Delete', card('Weekly prune')).click();
    await settle();
    button('Delete', dialog()).click();
    await settle();
    assert.equal(sharedState.toast.title, 'Could not delete it');
    assert.equal(sharedState.toast.message, message);
    assert.equal(dialog(), null);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('SchedulesTab opens the editor for a new or existing schedule and reloads when saved', async () => {
  await setup({ routes: { 'POST /api/schedules': { status: 201, body: { id: 9 } } } });
  button('New schedule').click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'New schedule');
  assert.ok($$('#sched-op option').length > 2, 'the operations are passed to the editor');
  button('Cancel').click();
  await settle();
  assert.equal(dialog(), null);

  button('Edit', card('Weekly prune')).click();
  await settle();
  assert.equal(dialog().querySelector('h2').textContent, 'Edit schedule: Weekly prune');
  assert.equal($('#sched-name').value, 'Weekly prune');
  button('Save changes').click();
  await settle();
  assert.equal(api.callsTo('PUT', '/api/schedules/2').length, 1);
  assert.equal(dialog(), null);
  assert.equal(listCalls().length, 2);
});

test('SchedulesTab polls every 30 seconds, but not while hidden or while a dialog is open, and stops on unmount', async () => {
  await setup();
  mock.timers.tick(30000);
  await settle();
  assert.equal(listCalls().length, 2);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  mock.timers.tick(30000);
  await settle();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  assert.equal(listCalls().length, 2);

  button('New schedule').click();
  await settle();
  mock.timers.tick(30000);
  await settle();
  assert.equal(listCalls().length, 2, 'the list does not change under an open editor');
  button('Cancel').click();
  await settle();

  wrapper.unmount();
  wrapper = null;
  mock.timers.tick(120000);
  await settle();
  assert.equal(listCalls().length, 2);
});

test('SchedulesTab ignores a slow list answer that arrives after a newer one', async () => {
  const slow = deferred();
  let call = 0;
  await setup({
    routes: {
      'GET /api/schedules': async () => {
        call += 1;
        if (call === 1) {
          await slow.promise;
          return { body: [{ ...schedules()[0], name: 'Old name' }] };
        }
        return { body: schedules() };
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
