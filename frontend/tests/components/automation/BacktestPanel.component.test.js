import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import BacktestPanel from '../../../src/features/automation/BacktestPanel.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, deferred, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;

const result = (over = {}) => ({
  supported: true,
  days: 7,
  would_fire: 3,
  events_considered: 5,
  skipped: { cooldown: 1, maintenance: 0, scope: 1, breaker: 0 },
  containers: ['web-1', 'web-2'],
  breaker_would_open: false,
  actual: { fired: 2, dry_run: 0, denied: 1 },
  per_day: [{ date: '2030-01-01', would_fire: 1 }, { date: '2030-01-02', would_fire: 2 }],
  timeline: [{ time: '2030-01-01T10:00:00Z', subject: 'web-1', decision: 'would_fire', message: 'unhealthy for 3 minutes' }],
  timeline_truncated: false,
  approximations: ['Health history is sampled.'],
  sources: [{ name: 'events', rows: 12 }],
  ...over,
});

function setup({ props = { ruleId: 5 }, route = { body: result() } } = {}) {
  signIn();
  api = mockApi({
    'POST /api/automation/rules/:id/backtest': route,
    'POST /api/automation/backtest': route,
  });
  wrapper = mount(BacktestPanel, { attachTo: document.body, props });
}
const runButton = () => $$('button').find((b) => /Run backtest|Replaying…/.test(b.textContent));
const run = async () => {
  runButton().click();
  await flush();
};

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('BacktestPanel explains itself and offers look-back periods, 7 days by default', () => {
  setup();
  assert.equal($('h3').textContent, 'Backtest');
  assert.match(text(), /Nothing is run and nothing is changed\./);
  assert.deepEqual($$('select option').map((o) => o.textContent), ['1 day', '3 days', '7 days', '14 days', '30 days']);
  assert.equal($('select').value, '7');
  assert.equal(runButton().disabled, false);
  assert.equal($('.au-callout'), null);
});

test('BacktestPanel replays a saved rule by id and shows the totals, the disk reading and what really happened', async () => {
  setup({ route: { body: result({ current: { used_percent: 87.456, limit_percent: 85, would_fire: true }, breaker_would_open: true }) } });
  await run();
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].path, '/api/automation/rules/5/backtest');
  assert.deepEqual(api.calls[0].json, { days: 7 });

  assert.equal($('.au-callout.info p').textContent, 'Over the last 7 days this rule would have acted 3 times on web-1, web-2; 1 held back by cooldown, 1 held back by scope; its circuit breaker would have opened.');
  const stats = $$('[role="listitem"]').map((s) => text(s));
  assert.deepEqual(stats, ['3would act', '5matching events', '1cooling down', '0in maintenance', '1production, no opt-in', '0stopped by the breaker']);
  assert.match(text($('.au-callout.bad')), /circuit breaker would have opened/);
  assert.match(text(), /The disk is 87\.5% full right now \(limit 85%\): the rule would act now\./);
  assert.ok($$('.au-callout.warn').some((c) => /the rule would act now/.test(c.textContent)));
  assert.deepEqual($$('.au-chip').map((c) => c.textContent.trim()).filter((t) => t.includes(':')), ['Acted: 2', 'Denied: 1'], 'zero counts are left out');
});

test('BacktestPanel shows the per-day bars, the timeline and the caveats', async () => {
  setup({ route: { body: result({ timeline_truncated: true }) } });
  await run();
  const bars = $('.au-bars');
  assert.equal(bars.getAttribute('role'), 'img');
  assert.equal(bars.getAttribute('aria-label'), 'Would act per day: 2030-01-01 1, 2030-01-02 2');
  assert.deepEqual($$('.au-bar').map((b) => b.style.height), ['50%', '100%']);
  assert.equal($('caption').textContent.trim(), 'Timeline (the first 1 entries)');
  const row = $$('tbody tr td').map((td) => td.textContent.trim());
  assert.equal(row[1], 'web-1');
  assert.equal(row[2], 'Would act');
  assert.equal(row[3], 'unhealthy for 3 minutes');
  assert.match(text($$('.au-callout.warn').at(-1)), /This is an approximation\.Health history is sampled\./);
  assert.match(text(), /Read: events \(12\)\./);
});

test('BacktestPanel reports a quiet period plainly', async () => {
  setup({ route: { body: result({ would_fire: 0, events_considered: 0, containers: [], per_day: [], timeline: [], actual: {}, sources: [], skipped: { cooldown: 0, maintenance: 0, scope: 0, breaker: 0 } }) } });
  await run();
  assert.match($('.au-callout.info').textContent, /found nothing in its history that this rule would have reacted to/);
  assert.equal($('.au-bars'), null);
  assert.equal($('table'), null);
});

test('BacktestPanel says so when the trigger cannot be replayed and shows no totals', async () => {
  setup({ route: { body: result({ supported: false, would_fire: 0, per_day: [], timeline: [], sources: [], approximations: ['LightHouse does not store the disk usage over time.'] }) } });
  await run();
  const callout = $('.au-callout.warn');
  assert.match(callout.textContent, /LightHouse does not store the disk usage over time\./);
  assert.equal($('[aria-label="Backtest totals"]'), null);
});

test('BacktestPanel sends the chosen look-back period', async () => {
  setup();
  const select = $('select');
  select.value = '30';
  select.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  await run();
  assert.deepEqual(api.calls[0].json, { days: 30 });
  assert.match($('.au-callout').textContent, /Over the last 7 days/, 'the report states the days the server replayed');
});

test('BacktestPanel replays an unsaved definition by sending the payload with the days', async () => {
  const payload = { name: 'New rule', trigger_type: 'oom', trigger_params: {} };
  setup({ props: { payload } });
  await run();
  assert.equal(api.calls[0].path, '/api/automation/backtest');
  assert.deepEqual(api.calls[0].json, { name: 'New rule', trigger_type: 'oom', trigger_params: {}, days: 7 });
});

test('BacktestPanel cannot run without a rule or payload, or while the definition is incomplete', async () => {
  setup({ props: {} });
  assert.equal(runButton().disabled, true);
  assert.match(text(), /Fix the highlighted fields first; the backtest needs a valid trigger and scope\./);
  await wrapper.setProps({ payload: { a: 1 } });
  assert.equal(runButton().disabled, false);
  assert.doesNotMatch(text(), /Fix the highlighted fields first/, 'the hint disappears once it can run');
  await wrapper.setProps({ ready: false });
  assert.equal(runButton().disabled, true);
  assert.match(text(), /Fix the highlighted fields first/);
  runButton().click();
  await flush();
  assert.equal(api.calls.length, 0);
});

test('BacktestPanel shows server errors (400, 403, 401, 500, network) and clears an earlier report', async () => {
  for (const [route, message] of [
    [{ status: 400, body: { error: 'unsupported trigger' } }, 'unsupported trigger'],
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ status: 500, body: {} }, 'Request failed (HTTP 500)'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    setup({ route });
    await run();
    assert.equal($('.au-error[role="alert"]').textContent, message);
    assert.equal($('.au-callout'), null);
    assert.equal(runButton().disabled, false, 'it can be tried again');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;

  let fail = false;
  setup({ route: () => (fail ? { status: 500, body: { error: 'later' } } : { body: result() }) });
  await run();
  assert.ok($('.au-callout'));
  fail = true;
  await run();
  assert.equal($('.au-callout'), null, 'the old report is not left next to the error');
  assert.equal($('.au-error').textContent, 'later');
});

test('BacktestPanel shows progress and does not send a second request while replaying', async () => {
  const gate = deferred();
  setup({ route: async () => { await gate.promise; return { body: result() }; } });
  const button = runButton();
  button.click();
  button.click();
  await flush();
  assert.equal(runButton().textContent.trim(), 'Replaying…');
  assert.equal(runButton().disabled, true);
  gate.resolve();
  await flush();
  assert.equal(api.calls.length, 1);
  assert.equal(runButton().textContent.trim(), 'Run backtest');
});

test('BacktestPanel drops a report once the definition it replayed changes', async () => {
  setup({ props: { payload: { trigger_type: 'oom' } } });
  await run();
  assert.ok($('.au-callout'));
  await wrapper.setProps({ payload: { trigger_type: 'oom' } });
  assert.ok($('.au-callout'), 'an identical definition keeps the report');
  await wrapper.setProps({ payload: { trigger_type: 'exit_nonzero' } });
  assert.equal($('.au-callout'), null);
  assert.equal($('.au-error'), null);
});

test('BacktestPanel ignores an answer that arrives after the definition changed', async () => {
  const gate = deferred();
  setup({ props: { payload: { trigger_type: 'oom' } }, route: async () => { await gate.promise; return { body: result() }; } });
  runButton().click();
  await flush();
  assert.equal(runButton().disabled, true);
  await wrapper.setProps({ payload: { trigger_type: 'exit_nonzero' } });
  assert.equal(runButton().disabled, false, 'loading is cleared by the change');
  gate.resolve();
  await flush();
  assert.equal($('.au-callout'), null, 'the stale report was dropped');
});

test('BacktestPanel ignores an answer that arrives after it was unmounted', async () => {
  const gate = deferred();
  setup({ route: async () => { await gate.promise; return { body: result() }; } });
  runButton().click();
  await flush();
  wrapper.unmount();
  wrapper = null;
  gate.resolve();
  await flush();
  assert.equal(document.querySelector('.au-callout'), null);
});

test('each BacktestPanel names its own heading so labels do not collide', () => {
  setup();
  const first = $('h3').id;
  const second = mount(BacktestPanel, { attachTo: document.body, props: { ruleId: 6 } });
  const ids = $$('h3').map((h) => h.id);
  assert.notEqual(ids[0], ids[1]);
  assert.ok(ids.includes(first));
  assert.equal($(`#${first}-days`).tagName, 'SELECT');
  second.unmount();
});
