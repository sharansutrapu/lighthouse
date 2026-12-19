import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import InboxView from '../../../src/features/inbox/InboxView.vue';
import { inboxState, resetInboxState } from '../../../src/features/inbox/inboxStore.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, setValue, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetInboxState();
  resetState();
});

const iso = (offsetMs = 0) => new Date(Date.now() + offsetMs).toISOString();
const item = (id, over = {}) => ({
  id,
  title: `Problem ${id}`,
  severity: 'high',
  status: 'open',
  subject_kind: 'container',
  subject: `web${id}`,
  occurrences: 1,
  first_seen: iso(-60_000),
  last_seen: iso(-30_000),
  evidence: {},
  actions: [],
  ...over,
});
const summary = (over = {}) => ({
  open_total: 2,
  by_severity: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
  top: [],
  detectors: [{ name: 'crashes', last_run: iso(-5000), last_error: '' }],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/attention': (req) => ({ body: req.query.status === 'open,acked' ? [item(1, { severity: 'critical' }), item(2)] : [] }),
    'GET /api/attention/summary': { body: summary() },
    ...over,
  };
}

async function mountView(user = { id: 1, username: 'alice', is_admin: false }) {
  signIn(user);
  const mounted = await mountWithRouter(InboxView, { path: '/inbox', routes: [{ path: '/inbox', component: { render: () => null } }] });
  wrapper = mounted.wrapper;
  return mounted;
}

const lists = () => api.callsTo('GET', '/api/attention');
const cards = () => $$(wrapper, 'article.inbox-card');
const card = (title) => cards().find((c) => c.textContent.includes(title));

test('loads the open tab with the right filter, groups items by severity and shows the hero counts', async () => {
  api = mockApi(routes());
  await mountView();
  assert.deepEqual(lists()[0].query, { status: 'open,acked', limit: '200' });
  assert.equal(api.callsTo('GET', '/api/attention/summary').length, 1);
  const groups = $$(wrapper, '.inbox-group-head').map((g) => [...g.querySelectorAll('span')].map((s) => s.textContent).join(' '));
  assert.deepEqual(groups, ['Critical 1', 'High 1']);
  assert.ok(card('Problem 1'));
  const stats = $$(wrapper, '.page-hero-stat').map((s) => s.textContent.replace(/\s+/g, ' ').trim());
  assert.deepEqual(stats, ['1Critical', '1High', '0Medium', '0Low']);
  assert.equal($(wrapper, '.pill-count').textContent, '2');
  assert.match($(wrapper, '.inbox-updated').textContent, /Updated just now/);
  assert.equal($(wrapper, '[role="tab"][aria-selected="true"]').textContent.trim().startsWith('Open'), true);
});

test('does not request the summary again when the shared store already holds one', async () => {
  inboxState.summary = summary();
  inboxState.loaded = true;
  api = mockApi(routes());
  await mountView();
  assert.equal(api.callsTo('GET', '/api/attention/summary').length, 0);
});

test('shows a loading state until the first answer arrives', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/attention': async () => { await gate.promise; return { body: [item(1)] }; } }));
  await mountView();
  assert.match($(wrapper, '[role="status"]').textContent, /Loading the inbox/);
  assert.equal($(wrapper, '#inbox-panel').getAttribute('aria-busy'), 'true');
  assert.equal(buttonByText(wrapper, 'Refresh').disabled, true);
  gate.release();
  await flush();
  assert.equal(cards().length, 1);
  assert.equal($(wrapper, '#inbox-panel').getAttribute('aria-busy'), 'false');
});

test('an empty open tab says "All clear" once the checks have run', async () => {
  api = mockApi(routes({ 'GET /api/attention': { body: [] }, 'GET /api/attention/summary': { body: summary({ open_total: 0, by_severity: {} }) } }));
  await mountView();
  assert.equal($(wrapper, '.inbox-state h2').textContent, 'All clear');
  assert.match(wrapper.text(), /Nothing needs your attention/);
  assert.match($(wrapper, '.inbox-checks').textContent, /crashes \u00b7 (5s ago|just now)/);
});

test('an empty tab is not called healthy when a check is failing', async () => {
  api = mockApi(routes({
    'GET /api/attention': { body: [] },
    'GET /api/attention/summary': {
      body: summary({ open_total: 0, detectors: [{ name: 'disk', last_run: iso(-1000), last_error: 'permission denied' }, { name: 'crashes', last_run: null }] }),
    },
  }));
  await mountView();
  assert.equal($(wrapper, '.inbox-state h2').textContent, 'Nothing is open right now');
  assert.match(wrapper.text(), /1 check could not run on the last try \(disk\)/);
  assert.match($$(wrapper, '.inbox-checks li')[0].textContent, /failing/);
  assert.match($$(wrapper, '.inbox-checks li')[1].textContent, /not run yet/);
});

test('an empty tab before any check has run does not claim that "0 checks" failed', async () => {
  api = mockApi(routes({
    'GET /api/attention': { body: [] },
    'GET /api/attention/summary': { body: summary({ open_total: 0, detectors: [] }) },
  }));
  await mountView();
  assert.doesNotMatch(wrapper.text(), /0 checks/);
  assert.match(wrapper.text(), /checks have not run yet/);
  assert.equal($(wrapper, '.inbox-checks'), null);
});

test('a failed first load shows the error with a working Try again', async () => {
  let fail = true;
  api = mockApi(routes({ 'GET /api/attention': () => (fail ? { status: 500, body: { error: 'inbox database locked' } } : { body: [item(1)] }) }));
  await mountView();
  const alert = $(wrapper, '[role="alert"]');
  assert.match(alert.textContent, /The inbox could not be loaded/);
  assert.match(alert.textContent, /inbox database locked/);
  fail = false;
  buttonByText(wrapper, 'Try again').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.equal(cards().length, 1);
});

test('401, 403 and network failures are shown as errors, not an empty inbox', async () => {
  for (const reply of [
    { status: 401, body: { error: 'Authentication required' } },
    { status: 403, body: { error: 'Forbidden' } },
    { networkError: true },
  ]) {
    api = mockApi(routes({ 'GET /api/attention': reply }));
    await mountView();
    assert.ok($(wrapper, '[role="alert"]'));
    assert.equal(cards().length, 0);
    assert.doesNotMatch(wrapper.text(), /All clear/);
    wrapper.unmount();
    api.restore();
    resetInboxState();
  }
  wrapper = null;
  api = null;
});

test('a refresh failure keeps the earlier items on screen and says so', async () => {
  let fail = false;
  api = mockApi(routes({ 'GET /api/attention': () => (fail ? { status: 500, body: { error: 'temporarily down' } } : { body: [item(1)] }) }));
  await mountView();
  fail = true;
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(cards().length, 1);
  assert.match($(wrapper, '[role="status"]').textContent, /showing what was loaded earlier. temporarily down/);
});

test('Refresh reloads both the list and the summary', async () => {
  api = mockApi(routes());
  await mountView();
  const before = lists().length;
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.ok(lists().length > before);
  assert.equal(api.callsTo('GET', '/api/attention/summary').length, 2);
});

test('switching tabs requests that tab\'s statuses and shows its own empty message', async () => {
  api = mockApi(routes());
  await mountView();
  const statuses = () => lists().map((c) => c.query.status);
  $(wrapper, '#inbox-tab-snoozed').click();
  await flush();
  assert.ok(statuses().includes('snoozed'));
  assert.equal($(wrapper, '#inbox-tab-snoozed').getAttribute('aria-selected'), 'true');
  assert.equal($(wrapper, '#inbox-tab-open').getAttribute('tabindex'), '-1');
  assert.equal($(wrapper, '.inbox-state h3').textContent, 'Nothing is snoozed');
  $(wrapper, '#inbox-tab-resolved').click();
  await flush();
  assert.ok(statuses().includes('resolved'));
  assert.equal($(wrapper, '.inbox-state h3').textContent, 'Nothing has been resolved yet');
  const count = lists().length;
  $(wrapper, '#inbox-tab-resolved').click();
  await flush();
  assert.equal(lists().length, count, 'selecting the active tab again does nothing');
});

test('arrow keys move between tabs (wrapping) and focus the new tab', async () => {
  api = mockApi(routes());
  await mountView();
  const tablist = $(wrapper, '[role="tablist"]');
  tablist.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
  await flush();
  assert.equal($(wrapper, '#inbox-tab-snoozed').getAttribute('aria-selected'), 'true');
  assert.equal(document.activeElement.id, 'inbox-tab-snoozed');
  tablist.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
  await flush();
  tablist.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
  await flush();
  assert.equal($(wrapper, '#inbox-tab-resolved').getAttribute('aria-selected'), 'true', 'wraps around');
  tablist.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
  assert.equal($(wrapper, '#inbox-tab-resolved').getAttribute('aria-selected'), 'true', 'other keys are ignored');
});

test('a slow answer for a tab the user has left never replaces the current tab\'s items', async () => {
  const slow = deferred();
  let hold = false;
  api = mockApi(routes({
    'GET /api/attention': async (req) => {
      if (req.query.status === 'open,acked') {
        if (hold) {
          await slow.promise;
          return { body: [item(77, { title: 'Stale open item' })] };
        }
        return { body: [item(1)] };
      }
      return { body: [item(5, { status: 'snoozed', snoozed_until: iso(3_600_000), title: 'Snoozed one' })] };
    },
  }));
  await mountView();
  await flush();
  hold = true;
  buttonByText(wrapper, 'Refresh').click();
  await flush(2);
  $(wrapper, '#inbox-tab-snoozed').click();
  await flush();
  assert.ok(card('Snoozed one'));
  slow.release();
  await flush();
  assert.equal(card('Stale open item'), undefined);
  assert.ok(card('Snoozed one'));
});

test('Acknowledge posts without a body, toasts, and refreshes the list and summary', async () => {
  api = mockApi(routes({ 'POST /api/attention/:id/ack': { body: {} } }));
  await mountView();
  await flush();
  const listsBefore = lists().length;
  buttonByText(card('Problem 2'), 'Acknowledge').click();
  await flush();
  const [call] = api.callsTo('POST', '/api/attention/2/ack');
  assert.equal(call.body, undefined);
  assert.equal(sharedState.toast.title, 'Acknowledged');
  assert.equal(sharedState.toast.type, 'success');
  assert.ok(lists().length > listsBefore);
  assert.equal(api.callsTo('GET', '/api/attention/summary').length, 2);
});

test('while an item is being changed its controls are disabled so it cannot be changed twice', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/attention/:id/ack': async () => { await gate.promise; return { body: {} }; } }));
  await mountView();
  buttonByText(card('Problem 2'), 'Acknowledge').click();
  await flush(1);
  for (const b of $$(card('Problem 2'), 'button')) assert.equal(b.disabled, true);
  assert.equal(buttonByText(card('Problem 1'), 'Acknowledge').disabled, false, 'other items stay usable');
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/attention/2/ack').length, 1);
});

test('a failed update shows an error toast and still refreshes what is on screen', async () => {
  api = mockApi(routes({ 'POST /api/attention/:id/ack': { status: 403, body: { error: 'You may not acknowledge this' } } }));
  await mountView();
  await flush();
  const listsBefore = lists().length;
  buttonByText(card('Problem 2'), 'Acknowledge').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Could not update the item');
  assert.equal(sharedState.toast.message, 'You may not acknowledge this');
  assert.equal(sharedState.toast.type, 'error');
  assert.ok(lists().length > listsBefore);
});

test('snoozing sends the number of minutes; waking a snoozed item posts unsnooze', async () => {
  api = mockApi(routes({
    'GET /api/attention': (req) => ({ body: req.query.status === 'snoozed' ? [item(8, { status: 'snoozed', snoozed_until: iso(3_600_000) })] : [item(1)] }),
    'POST /api/attention/:id/snooze': { body: {} },
    'POST /api/attention/:id/unsnooze': { body: {} },
  }));
  await mountView();
  setValue($(card('Problem 1'), 'select'), '4h');
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/attention/1/snooze')[0].json, { minutes: 240 });
  assert.equal(sharedState.toast.title, 'Snoozed');
  assert.match(sharedState.toast.message, /come back in 4 hours/);

  $(wrapper, '#inbox-tab-snoozed').click();
  await flush();
  buttonByText(card('Problem 8'), 'Wake now').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/attention/8/unsnooze').length, 1);
  assert.equal(sharedState.toast.title, 'Back in the inbox');
});

test('Resolve opens a dialog; cancelling sends nothing, confirming sends the trimmed note', async () => {
  api = mockApi(routes({ 'POST /api/attention/:id/resolve': { body: {} } }));
  await mountView();
  buttonByText(card('Problem 2'), 'Resolve').click();
  await flush();
  assert.ok(document.body.querySelector('[role="dialog"]'));
  const cancel = [...document.body.querySelectorAll('[role="dialog"] button')].find((b) => b.textContent.trim() === 'Cancel');
  cancel.click();
  await flush();
  assert.equal(document.body.querySelector('[role="dialog"]'), null);
  assert.equal(api.callsTo('POST', '/api/attention/2/resolve').length, 0);

  buttonByText(card('Problem 2'), 'Resolve').click();
  await flush();
  setValue(document.body.querySelector('[role="dialog"] textarea'), '  patched  ');
  [...document.body.querySelectorAll('[role="dialog"] button')].find((b) => b.textContent.trim() === 'Resolve').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/attention/2/resolve')[0].json, { note: 'patched' });
  assert.equal(document.body.querySelector('[role="dialog"]'), null);
  assert.equal(sharedState.toast.title, 'Resolved');

  buttonByText(card('Problem 1'), 'Resolve').click();
  await flush();
  [...document.body.querySelectorAll('[role="dialog"] button')].find((b) => b.textContent.trim() === 'Resolve').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/attention/1/resolve')[0].json, {}, 'no note, no note field');
});

test('an operation action opens the dry-run dialog, and finishing it refreshes the inbox', async () => {
  api = mockApi(routes({
    'GET /api/attention': { body: [item(3, { actions: [{ label: 'Restart web', op_id: 'container.restart', params: { name: 'web' } }] })] },
    'POST /api/operations/:id/run': (req) => ({ body: req.json.dry_run ? { run: { status: 'dry_run' }, plan: 'Will restart' } : { run: { status: 'succeeded' }, plan: 'Restarted' } }),
  }));
  await mountView({ id: 1, username: 'root', is_admin: true });
  buttonByText(card('Problem 3'), 'Restart web').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/operations/container.restart/run')[0].json.dry_run, true);
  assert.match(document.body.querySelector('[role="dialog"]').textContent, /Will restart/);
  const before = lists().length;
  [...document.body.querySelectorAll('[role="dialog"] button')].find((b) => b.textContent.trim() === 'Run now').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/operations/container.restart/run')[1].json.dry_run, false);
  assert.ok(lists().length > before, 'list reloaded after the operation');
  [...document.body.querySelectorAll('[role="dialog"] button')].find((b) => b.textContent.trim() === 'Close').click();
  await flush();
  assert.equal(document.body.querySelector('[role="dialog"]'), null);
});

test('only an administrator is offered the override in the operation dialog', async () => {
  const blocked = { run: { status: 'blocked' }, findings: [{ severity: 'block', message: 'window', overridable: true }] };
  const routeSet = routes({
    'GET /api/attention': { body: [item(3, { actions: [{ label: 'Restart web', op_id: 'container.restart' }] })] },
    'POST /api/operations/:id/run': { body: blocked },
  });
  api = mockApi(routeSet);
  await mountView({ id: 2, username: 'bob', is_admin: false });
  buttonByText(card('Problem 3'), 'Restart web').click();
  await flush();
  assert.doesNotMatch(document.body.querySelector('[role="dialog"]').textContent, /Override and run/);
  wrapper.unmount();
  api.restore();
  api = mockApi(routeSet);
  await mountView({ id: 1, username: 'root', is_admin: true });
  buttonByText(card('Problem 3'), 'Restart web').click();
  await flush();
  assert.match(document.body.querySelector('[role="dialog"]').textContent, /Override and run/);
});

test('"Show more" appears for a full page, pages by the last id, skips duplicates and reports failures', async () => {
  const page = Array.from({ length: 200 }, (_, i) => item(1000 - i));
  let more = { body: [item(801), item(700)] };
  api = mockApi(routes({ 'GET /api/attention': (req) => (req.query.before_id ? more : { body: page }) }));
  await mountView();
  assert.equal(cards().length, 200);
  buttonByText(wrapper, 'Show more').click();
  await flush();
  assert.equal(lists().find((c) => c.query.before_id).query.before_id, '801', 'the cursor is the id of the last item loaded');
  assert.equal(cards().length, 201, 'the duplicate id 801 was not added twice');
  assert.equal(buttonByText(wrapper, 'Show more'), undefined, 'a short page ends the list');
});

test('a failing "Show more" toasts an error and keeps the button', async () => {
  const page = Array.from({ length: 200 }, (_, i) => item(1000 - i));
  api = mockApi(routes({ 'GET /api/attention': (req) => (req.query.before_id ? { status: 500, body: { error: 'cursor invalid' } } : { body: page }) }));
  await mountView();
  buttonByText(wrapper, 'Show more').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Could not load more');
  assert.equal(sharedState.toast.message, 'cursor invalid');
  assert.equal(cards().length, 200);
  assert.ok(buttonByText(wrapper, 'Show more'));
});

test('a page of items that arrives after the tab changed is discarded', async () => {
  const page = Array.from({ length: 200 }, (_, i) => item(1000 - i));
  const gate = deferred();
  api = mockApi(routes({
    'GET /api/attention': async (req) => {
      if (req.query.before_id) {
        await gate.promise;
        return { body: [item(5, { title: 'Late page item' })] };
      }
      return { body: req.query.status === 'snoozed' ? [] : page };
    },
  }));
  await mountView();
  buttonByText(wrapper, 'Show more').click();
  await flush(1);
  $(wrapper, '#inbox-tab-snoozed').click();
  await flush();
  gate.release();
  await flush();
  assert.equal(card('Late page item'), undefined);
  assert.equal($(wrapper, '.inbox-state h3').textContent, 'Nothing is snoozed');
});

test('when the shared summary is refreshed (30 s poll) the list follows, unless a dialog is open', async () => {
  api = mockApi(routes());
  inboxState.summary = summary();
  inboxState.loaded = true;
  inboxState.lastUpdated = 1;
  await mountView();
  assert.equal(lists().length, 1);
  inboxState.lastUpdated += 1;
  await flush();
  assert.equal(lists().length, 2, 'silent reload without showing the loading state');
  assert.equal($(wrapper, '[role="status"]'), null);

  buttonByText(card('Problem 2'), 'Resolve').click();
  await flush();
  inboxState.lastUpdated += 1;
  await flush();
  assert.equal(lists().length, 2, 'not while someone is typing a resolution note');
});

test('unmounting while a request is in flight is harmless and the late answer is ignored', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/attention': async () => { await gate.promise; return { body: [item(1)] }; } }));
  await mountView();
  const root = wrapper;
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
  assert.equal(root.element.querySelectorAll?.('article')?.length ?? 0, 0);
});
