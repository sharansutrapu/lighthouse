import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ScheduleEditor from '../../../src/features/automation/ScheduleEditor.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, operations, press, setValue, settle, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;

async function setup({ schedule = null, routes = {}, ops = operations() } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  api = mockApi({
    'POST /api/schedules': { status: 201, body: { id: 11 } },
    'PUT /api/schedules/:id': { body: { id: 4 } },
    'GET /api/schedules/preview': { body: { description: 'At 03:00 every day', next: ['2030-01-02T03:00:00Z', '2030-01-03T03:00:00Z', '2030-01-04T03:00:00Z'] } },
    ...routes,
  });
  wrapper = mount(ScheduleEditor, { attachTo: document.body, props: { schedule, operations: ops } });
  await settle();
}
const fill = async (id, value) => {
  setValue($(`#${id}`), value);
  await settle(2);
};
const tick = async (ms) => {
  mock.timers.tick(ms);
  await settle();
};
const errors = () => $$('.au-error[role="alert"]').map((e) => e.textContent);
const save = async () => {
  button(wrapper.props('schedule') ? 'Save changes' : 'Create schedule').click();
  await settle();
};
const posts = () => api.callsTo('POST', '/api/schedules');
const previews = () => api.callsTo('GET', '/api/schedules/preview');
const callout = () => text($('.au-callout.info'));
const existing = (over = {}) => ({
  id: 4, name: 'Nightly prune', enabled: true, cron_expr: '0 4 * * 1', timezone: 'UTC', op_id: 'images.prune',
  params: { mode: 'safe', older_than_days: '30' }, skip_if_unhealthy: false, missed_run_policy: 'run_once', notify_on_failure: false, ...over,
});

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('ScheduleEditor opens with sensible defaults for a new schedule', async () => {
  await setup();
  assert.equal($('h2').textContent, 'New schedule');
  assert.equal($('#sched-name').value, '');
  assert.equal($('#sched-op').value, '');
  assert.equal($('#sched-cron').value, '0 3 * * *');
  assert.equal($('#sched-preset').value, 'daily');
  assert.equal($('#sched-tz').value.length > 0, true);
  assert.equal($('input[name="sched-missed"]:checked').value, 'skip');
  const [notify, enabled] = $$('.au-check input');
  assert.deepEqual([notify.checked, enabled.checked], [true, true]);
  assert.equal($('.au-error'), null);
  assert.ok(button('Create schedule'));
});

test('ScheduleEditor groups operations by category and disables the ones the user may not run', async () => {
  await setup();
  assert.deepEqual($$('#sched-op optgroup').map((g) => g.label), ['Containers', 'Images', 'Stacks']);
  const redeploy = $$('#sched-op option').find((o) => o.value === 'stack.redeploy');
  assert.equal(redeploy.disabled, true);
  assert.equal(redeploy.textContent, 'Redeploy stack (not permitted)');
  assert.equal($$('#sched-op option').find((o) => o.value === 'container.restart').disabled, false);
});

test('ScheduleEditor loads an existing schedule for editing', async () => {
  await setup({ schedule: existing() });
  assert.equal($('h2').textContent, 'Edit schedule: Nightly prune');
  assert.equal($('#sched-name').value, 'Nightly prune');
  assert.equal($('#sched-op').value, 'images.prune');
  assert.equal($('#sched-cron').value, '0 4 * * 1');
  assert.equal($('#sched-tz').value, 'UTC');
  assert.equal($('#sched-param-mode').value, 'safe');
  assert.equal($('#sched-param-older_than_days').value, '30');
  assert.equal($('input[name="sched-missed"]:checked').value, 'run_once');
  assert.equal($$('.au-check input')[0].checked, false, 'failure alert is off');
  assert.match(text(), /Removes unused images\./);
  assert.ok(button('Save changes'));
});

test('ScheduleEditor shows the parameters of the chosen operation and forgets them when it changes', async () => {
  await setup();
  assert.equal($('#sched-param-mode'), null);
  await fill('sched-op', 'images.prune');
  assert.match(text(), /Removes unused images\./);
  await fill('sched-param-mode', 'all');
  await fill('sched-param-older_than_days', '7');

  await fill('sched-op', 'system.ping');
  assert.match(text(), /This operation takes no parameters\./);
  await fill('sched-op', 'images.prune');
  assert.equal($('#sched-param-mode').value, '', 'values of the previous choice are gone');
});

test('ScheduleEditor offers "skip while unhealthy" only for operations that act on a container', async () => {
  await setup();
  const labels = () => $$('.au-check').map((l) => l.textContent.trim());
  assert.equal(labels().some((t) => /Skip the run while the container is unhealthy/.test(t)), false);
  await fill('sched-op', 'container.restart');
  assert.equal(labels().some((t) => /Skip the run while the container is unhealthy/.test(t)), true);
  await fill('sched-op', 'images.prune');
  assert.equal(labels().some((t) => /Skip the run/.test(t)), false);
});

test('ScheduleEditor validates on save, showing each message beside its field', async () => {
  await setup();
  assert.equal($('.au-error'), null, 'nothing is flagged before the first attempt');
  await save();
  assert.deepEqual(errors(), ['Give it a name of up to 100 characters.', 'Choose the operation to run.']);
  assert.equal($('#sched-name').getAttribute('aria-invalid'), 'true');
  assert.equal($('#sched-op').getAttribute('aria-invalid'), 'true');
  assert.equal(posts().length, 0);

  await fill('sched-name', 'Backup');
  await fill('sched-op', 'system.ping');
  assert.deepEqual(errors(), []);
});

test('ScheduleEditor validates the cron expression, the time zone and required parameters', async () => {
  await setup();
  await fill('sched-name', 'Prune');
  await fill('sched-op', 'images.prune');
  await fill('sched-cron', '61 * * * *');
  await fill('sched-tz', '');
  await fill('sched-param-older_than_days', 'many');
  await save();
  assert.deepEqual(errors().sort(), [
    'Choose a time zone such as Europe/Paris or UTC.',
    'Mode is required.',
    'Older than (days) must be a whole number.',
    'minute: 61 is above the maximum (59)',
  ].sort());
  assert.equal(posts().length, 0);

  await fill('sched-cron', '*/10 * * * *');
  await fill('sched-tz', 'Europe/Paris');
  await fill('sched-param-older_than_days', '10');
  await fill('sched-param-mode', 'safe');
  assert.deepEqual(errors(), []);
});

test('ScheduleEditor rejects placeholders: only rules can use them', async () => {
  await setup();
  await fill('sched-name', 'Restart');
  await fill('sched-op', 'images.prune');
  await fill('sched-param-mode', 'safe');
  await fill('sched-param-note', 'for {{container}}');
  await save();
  assert.deepEqual(errors(), ['Placeholders such as {{container}} are only available in automation rules.']);
  assert.equal(posts().length, 0);
});

test('ScheduleEditor sends exactly the chosen schedule and reports success', async () => {
  await setup();
  await fill('sched-name', '  Nightly restart ');
  await fill('sched-op', 'container.restart');
  await fill('sched-param-container', ' web-1 ');
  await fill('sched-tz', 'UTC');
  setValue($('input[name="sched-missed"][value="run_once"]'), true);
  await settle(2);
  const [skipUnhealthy, notify, enabled] = $$('.au-check input');
  setValue(skipUnhealthy, true);
  setValue(notify, false);
  setValue(enabled, false);
  await settle(2);
  await save();

  assert.equal(posts().length, 1);
  assert.deepEqual(posts()[0].json, {
    name: 'Nightly restart', enabled: false, cron_expr: '0 3 * * *', timezone: 'UTC', op_id: 'container.restart',
    params: { container: 'web-1' }, skip_if_unhealthy: true, missed_run_policy: 'run_once', notify_on_failure: false,
  });
  assert.equal(wrapper.emitted('saved').length, 1);
  assert.deepEqual(wrapper.emitted('saved')[0][0], { id: 11 });
  assert.equal(sharedState.toast.title, 'Schedule created');
  assert.equal(sharedState.toast.message, 'Nightly restart');
});

test('ScheduleEditor drops empty parameters from the request', async () => {
  await setup();
  await fill('sched-name', 'Prune');
  await fill('sched-op', 'images.prune');
  await fill('sched-param-mode', 'all');
  await fill('sched-param-older_than_days', '   ');
  await save();
  assert.deepEqual(posts()[0].json.params, { mode: 'all' });
});

test('ScheduleEditor never sends "skip while unhealthy" for an operation without a container', async () => {
  await setup({ schedule: existing({ op_id: 'container.restart', params: { container: 'web' }, skip_if_unhealthy: true }) });
  await fill('sched-op', 'system.ping');
  await save();
  const put = api.callsTo('PUT', '/api/schedules/4')[0];
  assert.equal(put.json.skip_if_unhealthy, false);
  assert.equal(put.json.op_id, 'system.ping');
});

test('ScheduleEditor updates an existing schedule with PUT', async () => {
  await setup({ schedule: existing() });
  await fill('sched-name', 'Nightly prune v2');
  await save();
  assert.equal(posts().length, 0);
  const puts = api.callsTo('PUT', '/api/schedules/4');
  assert.equal(puts.length, 1);
  assert.equal(puts[0].json.name, 'Nightly prune v2');
  assert.equal(puts[0].json.cron_expr, '0 4 * * 1');
  assert.equal(sharedState.toast.title, 'Schedule saved');
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('ScheduleEditor shows server refusals (400, 403, 409, 401, network) and stays open', async () => {
  for (const [route, message] of [
    [{ status: 400, body: { error: 'invalid cron expression' } }, 'invalid cron expression'],
    [{ status: 403, body: { error: 'You may not run this operation' } }, 'You may not run this operation'],
    [{ status: 409, body: { error: 'name already used' } }, 'name already used'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'POST /api/schedules': route } });
    await fill('sched-name', 'X');
    await fill('sched-op', 'system.ping');
    await save();
    assert.equal($('.au-callout.bad[role="alert"]').textContent.trim(), message);
    assert.equal(wrapper.emitted('saved'), undefined);
    assert.equal(button('Create schedule').disabled, false);
    assert.equal(sharedState.toast.visible, false);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  wrapper = null;
});

test('ScheduleEditor blocks a double save and cannot be closed while saving', async () => {
  const gate = deferred();
  await setup({ routes: { 'POST /api/schedules': async () => { await gate.promise; return { status: 201, body: { id: 1 } }; } } });
  await fill('sched-name', 'X');
  await fill('sched-op', 'system.ping');
  const create = button('Create schedule');
  create.click();
  create.click();
  await settle();
  assert.equal(button('Saving…').disabled, true);
  assert.equal(button('Cancel').disabled, true);
  button('Cancel').click();
  press($('[role="dialog"]'), 'Escape');
  $('button[aria-label="Close"]').click();
  assert.equal(wrapper.emitted('close'), undefined);
  gate.resolve();
  await settle();
  assert.equal(posts().length, 1);
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('ScheduleEditor Cancel, Close and Escape close without saving', async () => {
  await setup();
  button('Cancel').click();
  press($('[role="dialog"]'), 'Escape');
  $('button[aria-label="Close"]').click();
  assert.equal(wrapper.emitted('close').length, 3);
  assert.equal(posts().length, 0);
});

// ─── cron preview ────────────────────────────────────────────────────────────

test('ScheduleEditor describes the expression at once and asks the server for the next runs after a pause', async () => {
  await setup({ schedule: existing({ cron_expr: '0 3 * * *' }) });
  assert.match(callout(), /At 03:00 every day \(UTC\)/);
  assert.match(callout(), /Calculating the next runs…/);
  await tick(349);
  assert.equal(previews().length, 0);
  await tick(1);
  assert.equal(previews().length, 1);
  assert.deepEqual(previews()[0].query, { cron: '0 3 * * *', tz: 'UTC', count: '5' });
  assert.match(callout(), /Next 3 runs:/);
  assert.deepEqual($$('.au-callout.info li').map((li) => li.textContent), ['Wed 2 Jan, 03:00 UTC', 'Thu 3 Jan, 03:00 UTC', 'Fri 4 Jan, 03:00 UTC']);
});

test('ScheduleEditor drops the shown runs as soon as the expression changes and shows the new ones after the pause', async () => {
  await setup({ schedule: existing({ cron_expr: '0 3 * * *' }) });
  await tick(350);
  assert.equal($$('.au-callout.info li').length, 3);
  await fill('sched-cron', '*/5 * * * *');
  assert.equal($$('.au-callout.info li').length, 0, 'runs for the previous expression are not left on screen');
  assert.match(callout(), /Every 5 minutes/);
  await tick(350);
  assert.equal(previews().at(-1).query.cron, '*/5 * * * *');
  assert.equal($$('.au-callout.info li').length, 3);
});

test('ScheduleEditor sends one preview request for rapid typing', async () => {
  await setup({ schedule: existing() });
  await tick(350);
  const base = previews().length;
  for (const expr of ['1 * * * *', '2 * * * *', '3 * * * *']) {
    await fill('sched-cron', expr);
    await tick(100);
  }
  await tick(350);
  assert.equal(previews().length, base + 1);
  assert.equal(previews().at(-1).query.cron, '3 * * * *');
});

test('ScheduleEditor explains an invalid expression without asking the server', async () => {
  await setup({ schedule: existing() });
  await tick(350);
  const base = previews().length;
  await fill('sched-cron', '* * *');
  await tick(1000);
  assert.equal(previews().length, base);
  assert.equal(callout(), 'Expected 5 fields (minute hour day-of-month month day-of-week), got 3.');
  await fill('sched-cron', '');
  assert.equal(callout(), 'Enter a cron expression.');
});

test('ScheduleEditor shows a preview error from the server (400, 403 and network)', async () => {
  for (const [route, message] of [
    [{ status: 400, body: { error: 'unknown time zone' } }, 'unknown time zone'],
    [{ status: 403, body: { error: 'forbidden' } }, 'forbidden'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ schedule: existing(), routes: { 'GET /api/schedules/preview': route } });
    await tick(350);
    assert.equal($('.au-callout .au-error').textContent, message);
    assert.equal($$('.au-callout li').length, 0);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  wrapper = null;
});

test('ScheduleEditor ignores a late preview for an earlier expression', async () => {
  const slow = deferred();
  await setup({
    schedule: existing({ cron_expr: '0 1 * * *' }),
    routes: {
      'GET /api/schedules/preview': async (req) => {
        if (req.query.cron === '0 1 * * *') {
          await slow.promise;
          return { body: { description: 'old answer', next: ['2030-01-01T01:00:00Z'] } };
        }
        return { body: { description: 'new answer', next: ['2030-01-01T02:00:00Z'] } };
      },
    },
  });
  await tick(350);
  await fill('sched-cron', '0 2 * * *');
  await tick(350);
  assert.match(callout(), /new answer/);
  slow.resolve();
  await settle();
  assert.match(callout(), /new answer/);
  assert.doesNotMatch(callout(), /old answer/);
});

test('ScheduleEditor re-checks the next runs when the time zone changes', async () => {
  await setup({ schedule: existing() });
  await tick(350);
  await fill('sched-tz', 'Europe/Paris');
  await tick(350);
  assert.equal(previews().at(-1).query.tz, 'Europe/Paris');
  await fill('sched-tz', '');
  await tick(1000);
  const count = previews().length;
  await tick(1000);
  assert.equal(previews().length, count, 'no request without a time zone');
});

test('ScheduleEditor presets fill in the expression, and a hand-written one switches back to "custom"', async () => {
  await setup({ schedule: existing({ cron_expr: '5 4 3 2 1' }) });
  assert.equal($('#sched-preset').value, 'custom');
  setValue($('#sched-preset'), 'weekdays');
  await settle(2);
  assert.equal($('#sched-cron').value, '0 9 * * 1-5');
  assert.equal($('#sched-preset').value, 'weekdays');
  await fill('sched-cron', '0 9 * * 1-4');
  assert.equal($('#sched-preset').value, 'custom');
  setValue($('#sched-preset'), 'custom');
  await settle(2);
  assert.equal($('#sched-cron').value, '0 9 * * 1-4', 'choosing "custom" keeps what was typed');
});

test('ScheduleEditor stops the preview timer when closed', async () => {
  await setup({ schedule: existing() });
  wrapper.unmount();
  wrapper = null;
  await tick(2000);
  assert.equal(previews().length, 0);
});
