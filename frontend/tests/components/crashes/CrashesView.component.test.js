import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import CrashesView from '../../../src/features/crashes/CrashesView.vue';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, crash, deferred, setValue, settle, signIn, signOut, text } from './_helpers.js';

const Blank = { render: () => null };
let api;
let wrapper;

const minutesAgo = (m) => new Date(Date.now() - m * 60_000).toISOString();
const firstPage = (over = {}) => ({
  reports: [
    crash(3, { created_at: minutesAgo(5), reason: 'oom', loop_count: 3, exit_code: 137, signal: 'SIGKILL', changed_since_last_run: true, container_name: 'web', title: 'web ran out of memory' }),
    crash(2, { created_at: minutesAgo(10), container_name: 'db', reason: 'unhealthy', image: 'postgres:16', title: 'db stopped while unhealthy', uptime_seconds: 3700 }),
    crash(1, { created_at: minutesAgo(15), container_name: 'web', title: 'web exited with code 1' }),
  ],
  has_more: false,
  next_before_id: 0,
  scope: null,
  ...over,
});

async function setup({ route = { body: firstPage() }, dateMock = false } = {}) {
  signIn();
  mock.timers.enable(dateMock ? { apis: ['setInterval', 'Date'], now: Date.now() } : { apis: ['setInterval'] });
  api = mockApi({ 'GET /api/crashes': route });
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/:p(.*)*', component: Blank }] });
  router.push('/');
  await router.isReady();
  wrapper = mount(CrashesView, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}
const rows = () => $$('tbody tr');
const listCalls = () => api.callsTo('GET', '/api/crashes');
const chip = (label) => $$('.cr-chip').find((c) => c.textContent.trim() === label);

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('CrashesView loads the newest 50 reports and shows each as a row with links, badges and timing', async () => {
  await setup();
  assert.equal(listCalls().length, 1);
  assert.deepEqual(listCalls()[0].query, { limit: '50' });
  assert.equal($('h1').textContent.replace(/\s+/g, ' ').trim(), 'Crashes 3 reports');
  assert.equal(rows().length, 3);

  const first = rows()[0];
  assert.equal(first.querySelector('td:nth-child(2) a').getAttribute('href'), '/crashes/3');
  assert.equal(first.querySelector('td:nth-child(2) a').textContent, 'web');
  assert.equal(first.querySelector('.cr-sub').textContent, 'nginx:1.27');
  assert.equal(first.querySelector('td:first-child').textContent, '5m ago');
  const third = text(first.querySelector('td:nth-child(3)'));
  assert.match(third, /Out of memoryExit 137 \(SIGKILL\)3× in 10 min changed web ran out of memory/);
  assert.equal(first.querySelector('td:nth-child(4)').textContent, '2m 05s');
  const open = first.querySelector('td:last-child a');
  assert.equal(open.getAttribute('aria-label'), 'Open crash report 3 for web');
  assert.equal(open.getAttribute('href'), '/crashes/3');

  assert.match(text(rows()[1]), /dbpostgres:16UnhealthyExit 1db stopped while unhealthy61m 40s/);
  assert.equal(rows()[1].querySelector('.badge-warning') !== null, true);
  assert.equal(rows()[2].textContent.includes('changed'), false);
  assert.equal(rows()[2].textContent.includes('in 10 min'), false);
});

test('CrashesView shows a loading state, and disables Refresh while loading', async () => {
  const gate = deferred();
  await setup({ route: async () => { await gate.promise; return { body: firstPage() }; } });
  assert.equal($('[role="status"]').textContent, 'Loading crash reports…');
  assert.equal(button('Loading…').disabled, true);
  gate.resolve();
  await settle();
  assert.equal($('[role="status"]'), null);
  assert.equal(button('Refresh').disabled, false);
});

test('CrashesView explains an empty history', async () => {
  await setup({ route: { body: { reports: [], has_more: false } } });
  assert.equal($('.empty-state-card h3').textContent, 'No crashes recorded');
  assert.match(text(), /Planned stops, restarts and clean exits are not reported\./);
  assert.equal($('table'), null);
  assert.equal($('h1 .badge').textContent, '0 reports');
});

test('CrashesView shows load errors with a retry (401, 403, 500, network)', async () => {
  for (const [route, message] of [
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ status: 500, body: {} }, 'Request failed (HTTP 500)'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ route });
    assert.equal($('[role="alert"] h3').textContent, 'Could not load crash reports');
    assert.equal($('[role="alert"] p').textContent, message);
    assert.equal($('table'), null);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }

  let attempt = 0;
  await setup({ route: () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: firstPage() }) });
  button('Try again').click();
  await settle();
  assert.equal($('[role="alert"]'), null);
  assert.equal(rows().length, 3);
});

test('CrashesView keeps the list and shows an inline error when a refresh fails', async () => {
  let fail = false;
  await setup({ route: () => (fail ? { status: 500, body: { error: 'database busy' } } : { body: firstPage() }) });
  fail = true;
  button('Refresh').click();
  await settle();
  assert.equal(rows().length, 3);
  assert.equal($('p.cr-error[role="alert"]').textContent, 'database busy');
  fail = false;
  button('Refresh').click();
  await settle();
  assert.equal($('p.cr-error'), null);
});

test('CrashesView explains what the list does not cover', async () => {
  await setup({ route: { body: firstPage({ scope: { mode: 'hub', remote_nodes_included: false } }) } });
  assert.equal($('[role="note"]').textContent, 'Only this hub’s own containers are covered.');
  wrapper.unmount();
  api.restore();
  mock.timers.reset();
  await setup({ route: { body: firstPage({ scope: { note: 'Only containers you can see.' } }) } });
  assert.equal($('[role="note"]').textContent, 'Only containers you can see.');
});

test('CrashesView filters by container name as you type, and suggests the names it knows', async () => {
  await setup();
  assert.deepEqual($$('#cr-container-names option').map((o) => o.value), ['db', 'web']);
  setValue($('#cr-container'), 'DB');
  await settle(2);
  assert.equal(rows().length, 1);
  assert.equal(rows()[0].querySelector('a').textContent, 'db');
  assert.equal($('h1 .badge').textContent, '1 report');
  setValue($('#cr-container'), 'zzz');
  await settle(2);
  assert.equal($('.empty-state-card h3').textContent, 'No reports match');
  assert.match(text(), /Nothing among the 3 loaded reports matches these filters\./);
  setValue($('#cr-container'), '');
  await settle(2);
  assert.equal(rows().length, 3);
  assert.equal(listCalls().length, 1, 'filtering is local and sends no request');
});

test('CrashesView filters by reason with toggle buttons that say which is pressed', async () => {
  await setup();
  assert.equal(chip('All reasons').getAttribute('aria-pressed'), 'true');
  chip('Out of memory').click();
  await settle(2);
  assert.equal(rows().length, 1);
  assert.equal(chip('Out of memory').getAttribute('aria-pressed'), 'true');
  assert.equal(chip('All reasons').getAttribute('aria-pressed'), 'false');
  assert.ok(chip('Out of memory').classList.contains('active'));
  chip('Unhealthy').click();
  await settle(2);
  assert.equal(rows().length, 1);
  assert.equal(rows()[0].querySelector('a').textContent, 'db');
  chip('Crashed').click();
  await settle(2);
  assert.equal(rows().length, 1);
  chip('All reasons').click();
  await settle(2);
  assert.equal(rows().length, 3);
});

test('CrashesView can group the reports by container, newest first, with a count and the worst severity', async () => {
  await setup();
  const box = $('.cr-check input');
  setValue(box, true);
  await settle(2);
  assert.equal($('table'), null);
  const groups = $$('.cr-group');
  assert.equal(groups.length, 2);
  assert.equal(groups[0].querySelector('h2 a').textContent, 'web');
  assert.equal(groups[0].querySelector('h2 a').getAttribute('href'), '/crashes/3', 'the title opens the latest report');
  assert.equal(groups[0].querySelector('.badge').textContent, '2 crashes');
  assert.ok(groups[0].querySelector('header .badge-error'), 'worst severity wins');
  assert.equal(groups[1].querySelector('.badge').textContent, '1 crash');
  assert.equal($$('li', groups[0]).length, 2);
  setValue($('.cr-check input'), false);
  await settle(2);
  assert.equal(rows().length, 3);
});

test('CrashesView lists at most five reports per group and says how many are older', async () => {
  const many = Array.from({ length: 7 }, (_, i) => crash(20 - i, { container_name: 'busy' }));
  await setup({ route: { body: { reports: many, has_more: false } } });
  setValue($('.cr-check input'), true);
  await settle(2);
  assert.equal($$('.cr-group li').length, 5);
  assert.match(text($('.cr-group')), /and 2 older/);
  assert.equal($('.cr-group header .badge').textContent, '7 crashes');
});

test('CrashesView pages back in time, merging without duplicates and hiding the button at the end', async () => {
  await setup({
    route: (req) => (req.query.before_id
      ? { body: { reports: [crash(1, { title: 'overlap' }), crash(0 + 0.5 > 0 ? 9 : 9, { container_name: 'old', title: 'older crash' })], has_more: false } }
      : { body: firstPage({ has_more: true, next_before_id: 1 }) }),
  });
  assert.equal(rows().length, 3);
  assert.ok(button('Load older reports'));
  button('Load older reports').click();
  await settle();
  assert.deepEqual(listCalls().at(-1).query, { limit: '50', before_id: '1' });
  assert.equal(rows().length, 4, 'the overlapping report appears once');
  assert.equal(button('Load older reports'), undefined);
});

test('CrashesView blocks a second "load older" while one is running, and shows a failure without losing the list', async () => {
  const gate = deferred();
  let page = 0;
  await setup({
    route: async (req) => {
      if (!req.query.before_id) return { body: firstPage({ has_more: true, next_before_id: 1 }) };
      page += 1;
      await gate.promise;
      return page === 1 ? { status: 500, body: { error: 'older page failed' } } : { body: { reports: [], has_more: false } };
    },
  });
  const more = button('Load older reports');
  more.click();
  more.click();
  await settle();
  assert.equal(button('Loading…').disabled, true);
  gate.resolve();
  await settle();
  assert.equal(listCalls().filter((c) => c.query.before_id).length, 1);
  assert.equal($('p.cr-error').textContent, 'older page failed');
  assert.equal(rows().length, 3);
  assert.ok(button('Load older reports'), 'it can be tried again');
});

test('CrashesView says filters only cover what is loaded and offers older reports when nothing matches', async () => {
  await setup({ route: { body: firstPage({ has_more: true, next_before_id: 1 }) } });
  chip('Out of memory').click();
  await settle(2);
  assert.match(text(), /Filters apply to the reports loaded so far; load older reports to search further back\./);
  setValue($('#cr-container'), 'nothing-like-this');
  await settle(2);
  assert.equal($('.empty-state-card h3').textContent, 'No reports match');
  assert.match(text(), /Older reports are not loaded yet\./);
  assert.ok(button('Load older reports'));
});

test('CrashesView drops a "load older" answer that arrives after a refresh', async () => {
  const slow = deferred();
  let refreshed = false;
  await setup({
    route: async (req) => {
      if (req.query.before_id) {
        await slow.promise;
        return { body: { reports: [crash(99, { title: 'stale older' })], has_more: false } };
      }
      return { body: refreshed ? firstPage({ has_more: false, reports: [crash(5, { title: 'fresh' })] }) : firstPage({ has_more: true, next_before_id: 1 }) };
    },
  });
  button('Load older reports').click();
  await settle();
  refreshed = true;
  button('Refresh').click();
  await settle();
  assert.equal(rows().length, 1);
  slow.resolve();
  await settle();
  assert.equal(rows().length, 1);
  assert.doesNotMatch(text(), /stale older/);
});

test('CrashesView keeps relative times fresh every 30 seconds and stops its clock on unmount', async () => {
  await setup({ dateMock: true });
  assert.equal(rows()[2].querySelector('td:first-child').textContent, '15m ago');
  mock.timers.tick(30000);
  await settle();
  mock.timers.tick(30000);
  await settle();
  assert.equal(rows()[2].querySelector('td:first-child').textContent, '16m ago');

  wrapper.unmount();
  wrapper = null;
  mock.timers.tick(120000);
  await settle();
});

test('CrashesView ignores an answer that arrives after it was unmounted', async () => {
  const gate = deferred();
  await setup({ route: async () => { await gate.promise; return { body: firstPage() }; } });
  wrapper.unmount();
  wrapper = null;
  gate.resolve();
  await settle();
  assert.equal(document.querySelector('table'), null);
});
