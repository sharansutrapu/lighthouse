import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import WindowEditor from '../../../src/features/automation/WindowEditor.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, press, setValue, settle, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;

const pad = (n) => String(n).padStart(2, '0');
const local = (date) => `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
const inHours = (h) => local(new Date(Date.now() + h * 3600_000));
const iso = (value) => new Date(value).toISOString();

async function setup({ existing = null, routes = {} } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  api = mockApi({
    'POST /api/maintenance-windows': { status: 201, body: { id: 5 } },
    'PUT /api/maintenance-windows/:id': { body: { id: 3 } },
    'GET /api/schedules/preview': { body: { description: 'At 02:00 every Sunday', next: ['2030-02-03T02:00:00Z', '2030-02-10T02:00:00Z'] } },
    ...routes,
  });
  wrapper = mount(WindowEditor, { attachTo: document.body, props: { existing } });
  await settle();
}
const fill = async (id, value) => {
  setValue($(`#${id}`), value);
  await settle(2);
};
const errors = () => $$('.au-error[role="alert"]').map((e) => e.textContent);
const save = async () => {
  button(wrapper.props('existing') ? 'Save changes' : 'Create window').click();
  await settle();
};
const posts = () => api.callsTo('POST', '/api/maintenance-windows');
const previews = () => api.callsTo('GET', '/api/schedules/preview');
const tick = async (ms) => {
  mock.timers.tick(ms);
  await settle();
};
const toggleRecurring = async () => {
  button('Repeats').click();
  await settle();
};

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('WindowEditor starts a one-off window an hour from now, muting alerts and holding automation', async () => {
  await setup();
  assert.equal($('h2').textContent, 'New maintenance window');
  assert.equal($('#win-name').value, '');
  assert.equal($('input[name="win-scope"]:checked').value, 'all');
  assert.equal($('#win-pattern'), null, 'no pattern for "everything"');
  assert.equal(button('Once').getAttribute('aria-pressed'), 'true');
  assert.equal(button('Repeats').getAttribute('aria-pressed'), 'false');
  const start = new Date($('#win-start').value).getTime();
  const end = new Date($('#win-end').value).getTime();
  assert.ok(Math.abs(start - (Date.now() + 3600_000)) < 120_000);
  assert.equal(end - start, 2 * 3600_000);
  const [alerts, automation, updates] = $$('fieldset:last-of-type input[type="checkbox"], .au-check input').slice(-3);
  assert.deepEqual([alerts.checked, automation.checked, updates.checked], [true, true, false]);
  assert.equal(button('Create window').disabled, false);
  assert.equal($('.au-error'), null, 'no messages before the first attempt to save');
});

test('WindowEditor loads an existing recurring window for editing', async () => {
  await setup({
    existing: { id: 3, name: 'Weekly', scope_kind: 'label_env', pattern: 'staging', recurring: true, cron_expr: '0 1 * * 1', timezone: 'Europe/Paris', duration_minutes: 90, suppress_alerts: false, hold_automation: false, hold_updates: true, banner: 'Hi' },
  });
  assert.equal($('h2').textContent, 'Edit window: Weekly');
  assert.equal($('#win-name').value, 'Weekly');
  assert.equal($('input[name="win-scope"]:checked').value, 'label_env');
  assert.equal($('#win-pattern').value, 'staging');
  assert.equal(button('Repeats').getAttribute('aria-pressed'), 'true');
  assert.equal($('#win-cron').value, '0 1 * * 1');
  assert.equal($('#win-tz').value, 'Europe/Paris');
  assert.equal($('#win-duration').value, '90');
  assert.equal($('#win-banner').value, 'Hi');
  assert.ok(button('Save changes'));
});

test('WindowEditor requires a name and does not send an invalid window', async () => {
  await setup();
  await save();
  assert.deepEqual(errors(), ['Give it a name of up to 100 characters.']);
  assert.equal($('#win-name').getAttribute('aria-invalid'), 'true');
  assert.equal(posts().length, 0);

  await fill('win-name', 'Upgrade');
  assert.deepEqual(errors(), [], 'the message goes away as soon as the problem is fixed');
  assert.equal($('#win-name').getAttribute('aria-invalid'), 'false');
});

test('WindowEditor validates the scope pattern for each kind of scope', async () => {
  await setup();
  await fill('win-name', 'W');
  const radio = async (value) => {
    setValue($(`input[name="win-scope"][value="${value}"]`), true);
    await settle(2);
  };

  await radio('container_pattern');
  assert.match($('label[for="win-pattern"]').textContent, /Container pattern/);
  await save();
  assert.deepEqual(errors(), ['Enter a container pattern.']);
  await fill('win-pattern', '([');
  assert.deepEqual(errors(), ['This is not a valid regular expression.']);
  await fill('win-pattern', 'x'.repeat(201));
  assert.match(errors()[0], /at most 200 characters/);
  await fill('win-pattern', '^db-.*');
  assert.deepEqual(errors(), []);

  await radio('label_env');
  assert.match($('label[for="win-pattern"]').textContent, /Environment/);
  assert.equal($('#win-pattern').placeholder, 'staging');
  await fill('win-pattern', 'not valid!');
  assert.deepEqual(errors(), ['Use 1-40 letters, digits, dots, dashes or underscores.']);
  await fill('win-pattern', 'prod');
  assert.deepEqual(errors(), []);

  await radio('all');
  assert.equal($('#win-pattern'), null);
});

test('WindowEditor requires at least one effect', async () => {
  await setup();
  await fill('win-name', 'W');
  const [alerts, automation] = $$('.au-check input');
  setValue(alerts, false);
  setValue(automation, false);
  await settle(2);
  await save();
  assert.deepEqual(errors(), ['Choose at least one thing the window does: mute alerts, hold automation or hold updates.']);
  setValue($$('.au-check input')[2], true);
  await settle(2);
  assert.deepEqual(errors(), []);
});

test('WindowEditor validates one-off start and end times', async () => {
  await setup();
  await fill('win-name', 'W');

  await fill('win-start', '');
  await save();
  assert.ok(errors().includes('Choose when the window starts.'));
  await fill('win-start', inHours(2));
  await fill('win-end', inHours(1));
  assert.deepEqual(errors(), ['The window must end after it starts.']);

  await fill('win-start', inHours(-5));
  await fill('win-end', inHours(-4));
  assert.deepEqual(errors(), ['The window has already ended.']);

  await fill('win-start', inHours(1));
  await fill('win-end', inHours(1 + 32 * 24));
  assert.deepEqual(errors(), ['A one-off window can last at most 31 days.']);

  await fill('win-end', inHours(3));
  assert.deepEqual(errors(), []);
});

test('WindowEditor sends a one-off window in UTC with exactly the chosen settings', async () => {
  await setup();
  await fill('win-name', '  Rack move  ');
  await fill('win-start', inHours(2));
  await fill('win-end', inHours(4));
  await fill('win-banner', ' Back at noon ');
  setValue($$('.au-check input')[2], true);
  await settle(2);
  await save();

  assert.equal(posts().length, 1);
  assert.deepEqual(posts()[0].json, {
    name: 'Rack move',
    scope_kind: 'all',
    pattern: '',
    timezone: posts()[0].json.timezone,
    recurring: false,
    suppress_alerts: true,
    hold_automation: true,
    hold_updates: true,
    banner: 'Back at noon',
    starts_at: iso($('#win-start').value),
    ends_at: iso($('#win-end').value),
  });
  assert.ok(posts()[0].json.timezone);
  assert.equal(posts()[0].headers['content-type'], 'application/json');
});

test('WindowEditor sends a recurring window and reports success', async () => {
  await setup();
  await fill('win-name', 'Weekly');
  setValue($('input[name="win-scope"][value="container_pattern"]'), true);
  await settle(2);
  await fill('win-pattern', '^db-');
  await toggleRecurring();
  await fill('win-tz', 'UTC');
  await fill('win-cron', '0 3 * * 1');
  await fill('win-duration', '90');
  await save();

  assert.deepEqual(posts()[0].json, {
    name: 'Weekly', scope_kind: 'container_pattern', pattern: '^db-', timezone: 'UTC', recurring: true,
    suppress_alerts: true, hold_automation: true, hold_updates: false, banner: '', cron_expr: '0 3 * * 1', duration_minutes: 90,
  });
  assert.equal(wrapper.emitted('saved').length, 1);
  assert.deepEqual(wrapper.emitted('saved')[0][0], { id: 5 });
  assert.equal(sharedState.toast.title, 'Window created');
  assert.equal(sharedState.toast.message, 'Weekly');
});

test('WindowEditor updates an existing window with PUT', async () => {
  await setup({ existing: { id: 3, name: 'Weekly', scope_kind: 'all', recurring: true, cron_expr: '0 1 * * 1', timezone: 'UTC', duration_minutes: 60, suppress_alerts: true } });
  await fill('win-name', 'Weekly v2');
  await save();
  assert.equal(posts().length, 0);
  const puts = api.callsTo('PUT', '/api/maintenance-windows/3');
  assert.equal(puts.length, 1);
  assert.equal(puts[0].json.name, 'Weekly v2');
  assert.equal(sharedState.toast.title, 'Window saved');
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('WindowEditor validates a recurring window: cron, time zone and duration', async () => {
  await setup();
  await fill('win-name', 'W');
  await toggleRecurring();
  await fill('win-cron', 'nonsense');
  await fill('win-tz', '');
  await fill('win-duration', '0');
  await save();
  assert.deepEqual(errors().sort(), [
    'Choose a time zone such as Europe/Paris or UTC.',
    'Expected 5 fields (minute hour day-of-month month day-of-week), got 1.',
    'The duration must be 1 to 10080 minutes.',
  ].sort());
  assert.equal(posts().length, 0);

  await fill('win-cron', '0 2 * * 0');
  await fill('win-tz', 'UTC');
  await fill('win-duration', '10081');
  assert.deepEqual(errors(), ['The duration must be 1 to 10080 minutes.']);
  await fill('win-duration', '10080');
  assert.deepEqual(errors(), []);
});

test('WindowEditor presets set the cron expression and duration chips set the length', async () => {
  await setup();
  await toggleRecurring();
  assert.equal($('#win-preset').value, 'weekly');
  setValue($('#win-preset'), 'weekdays');
  await settle(2);
  assert.equal($('#win-cron').value, '0 9 * * 1-5');
  assert.equal($('#win-preset').value, 'weekdays');

  const chips = $$('[aria-label="Common durations"] button');
  assert.deepEqual(chips.map((c) => c.textContent), ['30 min', '1 h', '2 h', '4 h', '8 h', '24 h']);
  chips[3].click();
  await settle(2);
  assert.equal($('#win-duration').value, '240');
  assert.ok($$('[aria-label="Common durations"] button')[3].classList.contains('active'));
  assert.equal($$('[aria-label="Common durations"] button')[0].classList.contains('active'), false);
});

test('WindowEditor previews the next starts of a recurring window after a short pause', async () => {
  await setup();
  await toggleRecurring();
  await fill('win-tz', 'UTC');
  await tick(349);
  assert.equal(previews().length, 0, 'not before the debounce elapses');
  await tick(1);
  assert.equal(previews().length, 1);
  assert.deepEqual(previews()[0].query, { cron: '0 2 * * 0', tz: 'UTC', count: '5' });
  assert.match(text($('.au-callout.info')), /At 02:00 every Sunday \(UTC\)/);
  assert.deepEqual($$('.au-callout.info li').map((li) => li.textContent), ['Sun 3 Feb, 02:00 UTC', 'Sun 10 Feb, 02:00 UTC']);
});

test('WindowEditor does not ask the server about an invalid expression and says what is wrong', async () => {
  await setup();
  await toggleRecurring();
  await fill('win-cron', '61 * * * *');
  await tick(1000);
  assert.equal(previews().length, 0);
  assert.equal(text($('.au-callout.info')), 'minute: 61 is above the maximum (59)');
});

test('WindowEditor shows a preview failure inline and a single request for rapid typing', async () => {
  await setup({ routes: { 'GET /api/schedules/preview': { status: 400, body: { error: 'unknown time zone' } } } });
  await toggleRecurring();
  await fill('win-tz', 'UTC');
  await fill('win-cron', '0 1 * * *');
  await fill('win-cron', '0 2 * * *');
  await fill('win-cron', '0 3 * * *');
  await tick(350);
  assert.equal(previews().length, 1);
  assert.equal(previews()[0].query.cron, '0 3 * * *');
  assert.equal($('.au-callout .au-error').textContent, 'unknown time zone');
  assert.equal($$('.au-callout li').length, 0);
});

test('WindowEditor drops a late preview answer for an earlier expression', async () => {
  const slow = deferred();
  await setup({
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
  await toggleRecurring();
  await fill('win-tz', 'UTC');
  await fill('win-cron', '0 1 * * *');
  await tick(350);
  await fill('win-cron', '0 2 * * *');
  await tick(350);
  assert.match(text($('.au-callout.info')), /new answer/);
  slow.resolve();
  await settle();
  assert.match(text($('.au-callout.info')), /new answer/);
  assert.doesNotMatch(text($('.au-callout.info')), /old answer/);
});

test('WindowEditor cancels a pending preview when closed', async () => {
  await setup();
  await toggleRecurring();
  await fill('win-tz', 'UTC');
  wrapper.unmount();
  wrapper = null;
  await tick(1000);
  assert.equal(previews().length, 0);
});

test('WindowEditor shows server errors (400, 403, 409, network) and stays open for another try', async () => {
  for (const [route, message] of [
    [{ status: 400, body: { error: 'ends_at must be after starts_at' } }, 'ends_at must be after starts_at'],
    [{ status: 403, body: { error: 'Administrators only' } }, 'Administrators only'],
    [{ status: 409, body: { error: 'a window with this name exists' } }, 'a window with this name exists'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'POST /api/maintenance-windows': route } });
    await fill('win-name', 'W');
    await save();
    assert.equal($('.au-callout.bad[role="alert"]').textContent.trim(), message);
    assert.equal(wrapper.emitted('saved'), undefined);
    assert.equal(button('Create window').disabled, false, 'the user can retry');
    assert.equal(sharedState.toast.visible, false);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  wrapper = null;
});

test('WindowEditor clears an earlier server error when saving again', async () => {
  let attempt = 0;
  await setup({ routes: { 'POST /api/maintenance-windows': () => (++attempt === 1 ? { status: 500, body: { error: 'try later' } } : { status: 201, body: { id: 1 } }) } });
  await fill('win-name', 'W');
  await save();
  assert.ok($('.au-callout.bad'));
  await save();
  assert.equal($('.au-callout.bad'), null);
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('WindowEditor blocks a double save and cannot be dismissed while saving', async () => {
  const gate = deferred();
  await setup({ routes: { 'POST /api/maintenance-windows': async () => { await gate.promise; return { status: 201, body: { id: 1 } }; } } });
  await fill('win-name', 'W');
  const create = button('Create window');
  create.click();
  create.click();
  await settle();
  const saving = button('Saving…');
  assert.equal(saving.disabled, true);
  assert.equal(button('Cancel').disabled, true);
  button('Cancel').click();
  press($('[role="dialog"]'), 'Escape');
  $('button[aria-label="Close"]').click();
  assert.equal(wrapper.emitted('close'), undefined, 'a request in flight cannot be abandoned');

  gate.resolve();
  await settle();
  assert.equal(posts().length, 1);
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('WindowEditor Cancel, Close and Escape close it without saving', async () => {
  await setup();
  await fill('win-name', 'W');
  button('Cancel').click();
  press($('[role="dialog"]'), 'Escape');
  $('button[aria-label="Close"]').click();
  assert.equal(wrapper.emitted('close').length, 3);
  assert.equal(posts().length, 0);
});
