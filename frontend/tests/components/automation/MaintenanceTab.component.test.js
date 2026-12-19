import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import MaintenanceTab from '../../../src/features/automation/MaintenanceTab.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, settle, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;

const hours = (h) => new Date(Date.now() + h * 3600_000).toISOString();
const windows = () => [
  {
    id: 1, name: 'Nightly DB', scope_kind: 'container_pattern', pattern: '^db-', recurring: true, cron_expr: '0 2 * * *', description: 'At 02:00 every day',
    timezone: 'UTC', duration_minutes: 120, active_now: true, active_until: '2030-01-02T04:00:00Z', suppress_alerts: true, hold_automation: true,
    banner: 'Back soon', created_by: 'alice',
  },
  { id: 2, name: 'Rack move', scope_kind: 'all', recurring: false, starts_at: hours(24), ends_at: hours(30), hold_updates: true, created_by: 'bob' },
  { id: 3, name: 'Old work', scope_kind: 'label_env', pattern: 'staging', recurring: false, starts_at: hours(-30), ends_at: hours(-24), suppress_alerts: true },
  { id: 4, name: 'Weekly', scope_kind: 'all', recurring: true, cron_expr: '0 2 * * 0', timezone: 'UTC', duration_minutes: 60, next_start: '2030-02-03T02:00:00Z', suppress_alerts: true },
];

async function setup({ isAdmin = true, routes = {} } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] });
  api = mockApi({
    'GET /api/maintenance-windows': { body: windows() },
    'GET /api/maintenance-windows/active': { body: [windows()[0]] },
    'DELETE /api/maintenance-windows/:id': { status: 204 },
    'GET /api/schedules/preview': { body: { description: 'At 02:00 every Sunday', next: ['2030-02-03T02:00:00Z'] } },
    ...routes,
  });
  wrapper = mount(MaintenanceTab, { attachTo: document.body, props: { isAdmin } });
  await settle();
}
const cards = () => $$('[role="listitem"]');
const card = (name) => cards().find((c) => c.querySelector('h3').textContent === name);
const listCalls = () => api.calls.filter((c) => c.method === 'GET' && c.path.startsWith('/api/maintenance-windows'));

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  signOut();
  resetDom();
});

test('MaintenanceTab (admin) lists every window with its state, scope, timing and effects', async () => {
  await setup();
  assert.equal(listCalls()[0].path, '/api/maintenance-windows');
  assert.equal(cards().length, 4);

  const nightly = card('Nightly DB');
  assert.equal(nightly.querySelector('.badge').textContent, 'In force now');
  assert.ok(nightly.classList.contains('warn'));
  assert.match(text(nightly), /Containers matching \^db-/);
  assert.match(text(nightly), /At 02:00 every day \(UTC\) for 120 minutes · in force until Wed 2 Jan, 04:00 UTC/);
  assert.deepEqual($$('.badge-dim', nightly).map((b) => b.textContent), ['Alerts muted', 'Automation on hold']);
  assert.match(text(nightly), /“Back soon”/);
  assert.match(text(nightly), /Created by alice/);

  assert.equal(card('Rack move').querySelector('.badge').textContent, 'Upcoming');
  assert.match(text(card('Rack move')), /Everything/);
  assert.match(text(card('Rack move')), /until/);
  assert.equal(card('Old work').querySelector('.badge').textContent, 'Ended');
  assert.match(text(card('Old work')), /Environment staging/);
  const weekly = card('Weekly');
  assert.equal(weekly.querySelector('.badge').textContent, 'Repeats');
  assert.match(text(weekly), /0 2 \* \* 0 \(UTC\) for 60 minutes · next Sun 3 Feb, 02:00 UTC/);
});

test('MaintenanceTab lets an administrator create, edit and delete but not edit an ended window', async () => {
  await setup();
  assert.ok(button('New window'));
  assert.ok(button('Edit', card('Nightly DB')));
  assert.equal(button('Edit', card('Old work')), undefined);
  assert.ok(button('Delete', card('Old work')));
});

test('MaintenanceTab (non-admin) only sees windows in force and cannot change them', async () => {
  await setup({ isAdmin: false });
  assert.equal(listCalls()[0].path, '/api/maintenance-windows/active');
  assert.match(text(), /Only administrators can create or change maintenance windows/);
  assert.equal(button('New window'), undefined);
  assert.equal(button('Edit'), undefined);
  assert.equal(button('Delete'), undefined);
  assert.doesNotMatch(text(), /Created by/);
  assert.equal(cards().length, 1);
});

test('MaintenanceTab empty states differ for administrators and others', async () => {
  await setup({ routes: { 'GET /api/maintenance-windows': { body: [] } } });
  assert.equal($('.au-empty h3').textContent, 'No maintenance windows');
  assert.ok(button('Create a window'));
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ isAdmin: false, routes: { 'GET /api/maintenance-windows/active': { body: [] } } });
  assert.equal($('.au-empty h3').textContent, 'No maintenance in progress');
  assert.match(text($('.au-empty')), /Nothing is on hold right now\./);
  assert.equal(button('Create a window'), undefined);
});

test('MaintenanceTab shows a loading state, then load failures with a way to retry', async () => {
  const gate = deferred();
  await setup({ routes: { 'GET /api/maintenance-windows': async () => { await gate.promise; return { body: [] }; } } });
  assert.equal($('[role="status"]').textContent, 'Loading maintenance windows…');
  gate.resolve();
  await settle();
  assert.equal($('[role="status"]'), null);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  for (const [route, message] of [
    [{ status: 403, body: { error: 'Administrators only' } }, 'Administrators only'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'GET /api/maintenance-windows': route } });
    assert.match($('[role="alert"]').textContent, new RegExp(`Could not load the maintenance windows: ${message}`));
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }

  let attempt = 0;
  await setup({ routes: { 'GET /api/maintenance-windows': () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: windows() }) } });
  button('Try again').click();
  await settle();
  assert.equal(cards().length, 4);
});

test('MaintenanceTab keeps showing the list when a refresh fails', async () => {
  let fail = false;
  await setup({ routes: { 'GET /api/maintenance-windows': () => (fail ? { status: 500, body: { error: 'down' } } : { body: windows() }) } });
  fail = true;
  button('Refresh').click();
  await settle();
  assert.equal(cards().length, 4);
  assert.match($('[role="alert"]').textContent, /Could not refresh the maintenance windows \(down\)\. What you see may be out of date\./);
});

test('MaintenanceTab asks before deleting; cancelling sends nothing', async () => {
  await setup();
  button('Delete', card('Rack move')).click();
  await settle();
  assert.equal($('[role="dialog"] h2').textContent, 'Delete this window?');
  assert.match(text($('[role="dialog"]')), /Delete “Rack move”\? Alerts and automation return to normal straight away\./);
  button('Cancel').click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
  assert.equal(api.callsTo('DELETE', '/api/maintenance-windows/2').length, 0);
  assert.equal(cards().length, 4);
});

test('MaintenanceTab deletes after confirmation, toasts and reloads', async () => {
  await setup();
  const before = listCalls().length;
  button('Delete', card('Rack move')).click();
  await settle();
  button('Delete', $('[role="dialog"]')).click();
  await settle();
  assert.equal(api.callsTo('DELETE', '/api/maintenance-windows/2').length, 1);
  assert.equal(sharedState.toast.title, 'Window deleted');
  assert.equal(sharedState.toast.message, 'Rack move');
  assert.equal(sharedState.toast.type, 'success');
  assert.equal($('[role="dialog"]'), null);
  assert.equal(listCalls().length, before + 1);
});

test('MaintenanceTab blocks a double delete while the request runs', async () => {
  const gate = deferred();
  await setup({ routes: { 'DELETE /api/maintenance-windows/:id': async () => { await gate.promise; return { status: 204 }; } } });
  button('Delete', card('Rack move')).click();
  await settle();
  const confirm = button('Delete', $('[role="dialog"]'));
  confirm.click();
  await settle();
  const working = button('Working…');
  assert.equal(working.disabled, true);
  working.click();
  assert.equal(button('Cancel').disabled, true);
  assert.equal(button('Delete', card('Rack move')).disabled, true, 'the card button is disabled too');
  gate.resolve();
  await settle();
  assert.equal(api.callsTo('DELETE', '/api/maintenance-windows/2').length, 1);
  assert.equal($('[role="dialog"]'), null);
});

test('MaintenanceTab shows why a delete failed (403, 500, network)', async () => {
  for (const [route, message] of [
    [{ status: 403, body: { error: 'Administrators only' } }, 'Administrators only'],
    [{ status: 500, body: { error: 'database is locked' } }, 'database is locked'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'DELETE /api/maintenance-windows/:id': route } });
    button('Delete', card('Rack move')).click();
    await settle();
    button('Delete', $('[role="dialog"]')).click();
    await settle();
    assert.equal(sharedState.toast.title, 'Could not delete it');
    assert.equal(sharedState.toast.message, message);
    assert.equal(sharedState.toast.type, 'error');
    assert.equal($('[role="dialog"]'), null);
    assert.equal(cards().length, 4, 'the window is still listed');
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('MaintenanceTab opens the editor for a new or existing window and reloads after saving', async () => {
  await setup();
  button('New window').click();
  await settle();
  assert.equal($('[role="dialog"] h2').textContent, 'New maintenance window');
  button('Cancel').click();
  await settle();
  assert.equal($('[role="dialog"]'), null);

  button('Edit', card('Nightly DB')).click();
  await settle();
  assert.equal($('[role="dialog"] h2').textContent, 'Edit window: Nightly DB');
  assert.equal($('#win-name').value, 'Nightly DB');
});

test('MaintenanceTab refreshes after a window is saved', async () => {
  await setup({ routes: { 'POST /api/maintenance-windows': { status: 201, body: { id: 9 } } } });
  button('New window').click();
  await settle();
  const name = $('#win-name');
  name.value = 'Fresh window';
  name.dispatchEvent(new Event('input', { bubbles: true }));
  await settle();
  const before = listCalls().length;
  button('Create window').click();
  await settle();
  assert.equal(api.callsTo('POST', '/api/maintenance-windows').length, 1);
  assert.equal($('[role="dialog"]'), null);
  assert.equal(listCalls().length, before + 1);
});

test('MaintenanceTab switches list when the user turns out to be an administrator', async () => {
  await setup({ isAdmin: false });
  assert.equal(cards().length, 1);
  await wrapper.setProps({ isAdmin: true });
  await settle();
  assert.equal(listCalls().at(-1).path, '/api/maintenance-windows');
  assert.equal(cards().length, 4);
  assert.ok(button('New window'));
});

test('MaintenanceTab ignores a slow answer from before the role changed', async () => {
  const slow = deferred();
  await setup({
    isAdmin: false,
    routes: { 'GET /api/maintenance-windows/active': async () => { await slow.promise; return { body: [] }; } },
  });
  await wrapper.setProps({ isAdmin: true });
  await settle();
  assert.equal(cards().length, 4);
  slow.resolve();
  await settle();
  assert.equal(cards().length, 4, 'the stale empty list did not replace the admin list');
});

test('MaintenanceTab polls every 30 seconds, but not while hidden or while a dialog is open, and stops on unmount', async () => {
  await setup();
  const base = listCalls().length;
  mock.timers.tick(30000);
  await settle();
  assert.equal(listCalls().length, base + 1);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  mock.timers.tick(30000);
  await settle();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  assert.equal(listCalls().length, base + 1);

  button('Delete', card('Rack move')).click();
  await settle();
  mock.timers.tick(30000);
  await settle();
  assert.equal(listCalls().length, base + 1, 'no refresh behind a confirmation');
  button('Cancel').click();
  await settle();

  wrapper.unmount();
  wrapper = null;
  mock.timers.tick(120000);
  await settle();
  assert.equal(listCalls().length, base + 1);
});
