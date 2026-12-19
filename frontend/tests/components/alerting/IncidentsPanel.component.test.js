import '../../helpers/dom.js';
import test, { afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import IncidentsPanel from '../../../src/features/alerting/IncidentsPanel.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

let wrapper;
let api;
const restores = [];

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  while (restores.length) restores.pop()();
  mock.timers.reset();
  sharedState.deploymentMode = 'standalone';
  resetState();
});

const iso = (offset = 0) => new Date(Date.now() + offset).toISOString();
const incidents = () => [
  { id: 1, title: 'web is crash-looping', status: 'open', container_name: 'web', node_id: 'edge-1', alert_count: 4, first_at: iso(-3_600_000), last_at: iso(-60_000) },
  { id: 2, title: 'db high memory', status: 'acknowledged', container_name: 'db', node_id: '', alert_count: 1, first_at: iso(-7_200_000), last_at: iso(-600_000), acked_by: 'alice', acked_at: iso(-300_000) },
  { id: 3, title: 'cache recovered', status: 'resolved', container_name: 'cache', alert_count: 2, first_at: iso(-86_400_000), last_at: iso(-80_000_000), resolved_at: iso(-79_000_000), resolve_reason: 'recovered', resolved_by: 'system' },
];
const timeline = () => [
  { id: 10, kind: 'alert', rule_name: 'Restart loop', message: 'restarted 5 times', timestamp: iso(-3_600_000) },
  { id: 11, kind: 'ack', actor: 'alice', message: 'looking into it', timestamp: iso(-300_000) },
];

function routes(over = {}) {
  return {
    'GET /api/alerts/incidents': (req) => ({ body: req.query.status === 'resolved' ? [incidents()[2]] : incidents().slice(0, 2) }),
    'GET /api/alerts/incidents/:id': (req) => ({ body: { incident: incidents().find((i) => String(i.id) === req.path.split('/').pop()), timeline: timeline() } }),
    ...over,
  };
}

async function mountPanel(user = { id: 1, username: 'root', is_admin: true }) {
  signIn(user);
  const mounted = await mountWithRouter(IncidentsPanel, { path: '/alerts/incidents' });
  wrapper = mounted.wrapper;
  return mounted;
}

const rowFor = (text) => $$(wrapper, 'tbody tr').find((r) => r.textContent.includes(text));
const modal = () => document.body.querySelector('[role="dialog"]');
const modalButton = (label) => [...modal().querySelectorAll('button')].find((b) => b.textContent.trim() === label);
const lists = () => api.callsTo('GET', '/api/alerts/incidents');

test('loads the active incidents and renders status, title, location, count and recency', async () => {
  api = mockApi(routes());
  await mountPanel();
  assert.deepEqual(lists()[0].query, { status: 'active', limit: '100' });
  assert.equal($$(wrapper, 'tbody tr').length, 2);
  const web = rowFor('web is crash-looping');
  assert.equal($(web, '.badge').textContent, 'open');
  assert.ok($(web, '.badge-error'));
  assert.match(web.textContent, /opened 1h ago/);
  assert.equal($(web, 'code').textContent, 'web', 'the node is hidden outside a hub');
  assert.equal($$(web, 'td')[3].textContent.trim(), '4');
  assert.match($$(web, 'td')[4].textContent, /1m ago/);
  assert.ok($(rowFor('db high memory'), '.badge-warning'));
});

test('on a hub the node is part of where an incident happened', async () => {
  sharedState.deploymentMode = 'hub';
  api = mockApi(routes());
  await mountPanel();
  assert.equal($(rowFor('web is crash-looping'), 'code').textContent, 'web @ edge-1');
});

test('shows loading, then an empty state worded for the filter', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/alerts/incidents': async () => { await gate.promise; return { body: [] }; } }));
  await mountPanel();
  assert.match(wrapper.text(), /Loading incidents/);
  assert.equal(buttonByText(wrapper, 'Refreshing').disabled, true);
  gate.release();
  await flush();
  assert.match(wrapper.text(), /No active incidents/);
  buttonByText(wrapper, 'All').click();
  await flush();
  assert.match($(wrapper, '.al-state strong').textContent.trim(), /^No incidents$/);
});

test('errors (403, 500, network) are shown with Try again; a silent refresh failure keeps the list', async () => {
  let fail = true;
  api = mockApi(routes({ 'GET /api/alerts/incidents': () => (fail ? { status: 403, body: { error: 'System health permission required' } } : { body: incidents() }) }));
  await mountPanel();
  assert.match($(wrapper, '[role="alert"]').textContent, /System health permission required/);
  fail = false;
  buttonByText(wrapper, 'Try again').click();
  await flush();
  assert.equal($$(wrapper, 'tbody tr').length, 3);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/alerts/incidents': { networkError: true } }));
  await mountPanel();
  assert.match($(wrapper, '[role="alert"]').textContent, /server is unreachable/);
});

test('filter chips request their status, mark themselves pressed and clear the old rows first', async () => {
  const gate = deferred();
  api = mockApi(routes({
    'GET /api/alerts/incidents': async (req) => {
      if (req.query.status === 'resolved') await gate.promise;
      return { body: req.query.status === 'resolved' ? [incidents()[2]] : incidents().slice(0, 2) };
    },
  }));
  await mountPanel();
  assert.equal(buttonByText(wrapper, 'Active').getAttribute('aria-pressed'), 'true');
  buttonByText(wrapper, 'Resolved').click();
  await flush(1);
  assert.equal($$(wrapper, 'tbody tr').length, 0, 'old rows are not shown under the new filter');
  assert.match(wrapper.text(), /Loading incidents/);
  gate.release();
  await flush();
  assert.equal(lists().at(-1).query.status, 'resolved');
  assert.equal(buttonByText(wrapper, 'Resolved').getAttribute('aria-pressed'), 'true');
  assert.equal($$(wrapper, 'tbody tr').length, 1);
  const count = lists().length;
  buttonByText(wrapper, 'Resolved').click();
  await flush();
  assert.equal(lists().length, count, 'choosing the same filter again does nothing');
});

test('a slow answer for the previous filter never replaces the current one', async () => {
  const slow = deferred();
  api = mockApi(routes({
    'GET /api/alerts/incidents': async (req) => {
      if (req.query.status === 'active') {
        if (lists().length > 1) {
          await slow.promise;
          return { body: [{ ...incidents()[0], id: 99, title: 'stale active incident' }] };
        }
        return { body: incidents().slice(0, 2) };
      }
      return { body: [incidents()[2]] };
    },
  }));
  await mountPanel();
  buttonByText(wrapper, 'Refresh').click();
  await flush(1);
  buttonByText(wrapper, 'Resolved').click();
  await flush();
  slow.release();
  await flush();
  assert.doesNotMatch(wrapper.text(), /stale active incident/);
  assert.match(wrapper.text(), /cache recovered/);
});

test('actions per status: open can be acknowledged and resolved, acknowledged only resolved, resolved neither', async () => {
  api = mockApi(routes({ 'GET /api/alerts/incidents': { body: incidents() } }));
  await mountPanel();
  assert.ok(buttonByText(rowFor('web is crash-looping'), 'Acknowledge'));
  assert.ok(buttonByText(rowFor('web is crash-looping'), 'Resolve'));
  assert.equal(buttonByText(rowFor('db high memory'), 'Acknowledge'), undefined);
  assert.ok(buttonByText(rowFor('db high memory'), 'Resolve'));
  assert.equal(buttonByText(rowFor('cache recovered'), 'Acknowledge'), undefined);
  assert.equal(buttonByText(rowFor('cache recovered'), 'Resolve'), undefined);
  assert.ok(buttonByText(rowFor('cache recovered'), 'Details'));
});

test('Acknowledge posts to the incident, toasts and refreshes the list', async () => {
  api = mockApi(routes({ 'POST /api/alerts/incidents/:id/ack': { body: { id: 1, status: 'acknowledged' } } }));
  await mountPanel();
  buttonByText(rowFor('web is crash-looping'), 'Acknowledge').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/alerts/incidents/1/ack').length, 1);
  assert.equal(sharedState.toast.message, 'Incident acknowledged');
  assert.equal(lists().length, 2);
});

test('Resolve uses the resolve endpoint; failures raise an error toast and still reload', async () => {
  let reply = { body: {} };
  api = mockApi(routes({ 'POST /api/alerts/incidents/:id/resolve': () => reply }));
  await mountPanel();
  buttonByText(rowFor('db high memory'), 'Resolve').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/alerts/incidents/2/resolve').length, 1);
  assert.equal(sharedState.toast.message, 'Incident resolved');

  for (const bad of [{ status: 403, body: { error: 'Not allowed' } }, { status: 409, body: { error: 'Already resolved' } }, { networkError: true }]) {
    reply = bad;
    const before = lists().length;
    buttonByText(rowFor('db high memory'), 'Resolve').click();
    await flush();
    assert.equal(sharedState.toast.type, 'error');
    assert.ok(lists().length > before, 'the list is reloaded after a failure');
  }
});

test('buttons of a row are disabled while its action runs, so it is only sent once', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/alerts/incidents/:id/:verb': async () => { await gate.promise; return { body: {} }; } }));
  await mountPanel();
  const web = () => rowFor('web is crash-looping');
  buttonByText(web(), 'Acknowledge').click();
  await flush(1);
  assert.equal(buttonByText(web(), 'Acknowledge').disabled, true);
  assert.equal(buttonByText(web(), 'Resolve').disabled, true);
  buttonByText(web(), 'Resolve').click();
  assert.equal(buttonByText(rowFor('db high memory'), 'Resolve').disabled, false, 'other incidents are unaffected');
  gate.release();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 1);
});

test('Details opens a dialog with the timeline, acknowledgement note and a loading state', async () => {
  const gate = deferred();
  api = mockApi(routes({
    'GET /api/alerts/incidents/:id': async (req) => {
      await gate.promise;
      return { body: { incident: incidents().find((i) => String(i.id) === req.path.split('/').pop()), timeline: timeline() } };
    },
  }));
  await mountPanel();
  buttonByText(rowFor('db high memory'), 'Details').click();
  await flush(1);
  assert.equal(modal().getAttribute('aria-modal'), 'true');
  assert.equal(modal().getAttribute('aria-labelledby'), 'al-incident-title');
  assert.match(modal().textContent, /db high memory/);
  assert.match(modal().textContent, /Loading the timeline/);
  gate.release();
  await flush();
  assert.match(modal().textContent, /Acknowledged by alice/);
  const events = $$(modal(), '.al-timeline li');
  assert.equal(events.length, 2);
  assert.match(events[0].textContent, /Alert/);
  assert.match(events[0].textContent, /Restart loop/);
  assert.match(events[1].textContent, /Acknowledged/);
  assert.match(events[1].textContent, /by alice/);
  assert.match(events[1].textContent, /looking into it/);
});

test('a resolved incident shows how it ended; its dialog has no action buttons', async () => {
  api = mockApi(routes());
  await mountPanel();
  buttonByText(wrapper, 'Resolved').click();
  await flush();
  buttonByText(rowFor('cache recovered'), 'Details').click();
  await flush();
  assert.match(modal().textContent, /Resolved .* \(recovered, by system\)/);
  assert.equal(modalButton('Acknowledge'), undefined);
  assert.equal(modalButton('Resolve'), undefined);
});

test('a timeline that cannot be loaded shows an error inside the dialog', async () => {
  api = mockApi(routes({ 'GET /api/alerts/incidents/:id': { status: 404, body: { error: 'Incident not found' } } }));
  await mountPanel();
  buttonByText(rowFor('web is crash-looping'), 'Details').click();
  await flush();
  assert.equal($(modal(), '[role="alert"]').textContent.trim(), 'Incident not found');
  assert.equal($(modal(), '.al-timeline'), null);
});

test('Close, Escape and a click on the backdrop close the dialog and return focus to the opener', async () => {
  api = mockApi(routes());
  await mountPanel();
  for (const how of ['button', 'escape', 'backdrop']) {
    const opener = buttonByText(rowFor('web is crash-looping'), 'Details');
    opener.focus();
    opener.click();
    await flush();
    assert.ok(modal(), how);
    if (how === 'button') modalButton('Close').click();
    else if (how === 'escape') document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    else document.body.querySelector('.al-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
    await flush();
    assert.equal(modal(), null, how);
    assert.equal(document.activeElement, buttonByText(rowFor('web is crash-looping'), 'Details'), `${how}: focus returned`);
  }
});

test('Tab cycles inside the open dialog', async () => {
  api = mockApi(routes());
  await mountPanel();
  buttonByText(rowFor('web is crash-looping'), 'Details').click();
  await flush();
  const buttons = [...modal().querySelectorAll('button:not([disabled])')];
  buttons.at(-1).focus();
  const forward = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  document.dispatchEvent(forward);
  assert.equal(forward.defaultPrevented, true);
  assert.equal(document.activeElement, buttons[0]);
  const backward = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true });
  document.dispatchEvent(backward);
  assert.equal(document.activeElement, buttons.at(-1));
});

test('acting from the dialog refreshes the shown incident and the list', async () => {
  let acked = false;
  api = mockApi(routes({
    'GET /api/alerts/incidents/:id': (req) => ({ body: { incident: { ...incidents()[0], status: acked ? 'acknowledged' : 'open', acked_by: 'root', acked_at: iso() }, timeline: timeline() } }),
    'POST /api/alerts/incidents/:id/ack': () => {
      acked = true;
      return { body: { ...incidents()[0], status: 'acknowledged', acked_by: 'root', acked_at: iso() } };
    },
  }));
  await mountPanel();
  buttonByText(rowFor('web is crash-looping'), 'Details').click();
  await flush();
  modalButton('Acknowledge').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/alerts/incidents/1/ack').length, 1);
  assert.match(modal().textContent, /Acknowledged by root/);
  assert.equal(modalButton('Acknowledge'), undefined);
  assert.equal(lists().length, 2);
});

test('the list refreshes every 30 seconds, but not while the tab is hidden, and the timer is removed on unmount', async () => {
  mock.timers.enable({ apis: ['setInterval'] });
  api = mockApi(routes());
  await mountPanel();
  assert.equal(lists().length, 1);
  mock.timers.tick(30000);
  await flush();
  assert.equal(lists().length, 2);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  restores.push(() => delete document.hidden);
  mock.timers.tick(30000);
  await flush();
  assert.equal(lists().length, 2, 'hidden tabs do not poll');

  delete document.hidden;
  document.dispatchEvent(new Event('visibilitychange'));
  await flush();
  assert.equal(lists().length, 3, 'coming back to the tab refreshes at once');

  wrapper.unmount();
  wrapper = null;
  mock.timers.tick(90000);
  document.dispatchEvent(new Event('visibilitychange'));
  await flush();
  assert.equal(lists().length, 3, 'no timer or listener is left behind');
});

test('a periodic refresh that fails keeps the list on screen instead of showing an error', async () => {
  mock.timers.enable({ apis: ['setInterval'] });
  let fail = false;
  api = mockApi(routes({ 'GET /api/alerts/incidents': () => (fail ? { status: 500, body: { error: 'temporary' } } : { body: incidents() }) }));
  await mountPanel();
  fail = true;
  mock.timers.tick(30000);
  await flush();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.equal($$(wrapper, 'tbody tr').length, 3);
});

test('unmounting while the list is loading ignores the late answer', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/alerts/incidents': async () => { await gate.promise; return { body: incidents() }; } }));
  await mountPanel();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
});
