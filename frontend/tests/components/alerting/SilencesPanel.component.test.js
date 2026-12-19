import '../../helpers/dom.js';
import test, { afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import SilencesPanel from '../../../src/features/alerting/SilencesPanel.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  mock.timers.reset();
  resetState();
});

const iso = (offset = 0) => new Date(Date.now() + offset).toISOString();
const silences = () => [
  { id: 1, name: 'Deploy of web', reason: 'rolling update', matcher: { rule_ids: [4, 9], container: '^web-.*$', node_id: 'edge-1', labels: { env: 'prod' } }, starts_at: iso(-60_000), ends_at: iso(2 * 3_600_000), created_by: 'alice', created_at: iso(-60_000) },
  { id: 2, name: 'Nightly backup', matcher: { rule_name: '(?i)cpu' }, starts_at: iso(3_600_000), ends_at: iso(2 * 3_600_000), created_by: 'bob', created_at: iso(-300_000) },
  { id: 3, name: 'Old window', matcher: { container: 'db' }, starts_at: iso(-7_200_000), ends_at: iso(-3_600_000), created_by: 'carol', created_at: iso(-7_200_000) },
];
const rules = () => [{ id: 4, name: 'Restart loop' }, { id: 5, name: 'High CPU' }];

function routes(over = {}) {
  return {
    'GET /api/admin/alerts/silences': { body: silences() },
    'GET /api/admin/alerts/rules': { body: rules() },
    ...over,
  };
}

async function mountPanel() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(SilencesPanel, { path: '/alerts/silences' });
  wrapper = mounted.wrapper;
  return mounted;
}

const lists = () => api.callsTo('GET', '/api/admin/alerts/silences');
const rowFor = (text) => $$(wrapper, 'tbody tr').find((r) => r.textContent.includes(text));
const dlg = () => document.body.querySelector('[role="dialog"]');
const alertDialog = () => document.body.querySelector('[role="alertdialog"]');
const field = (id) => document.getElementById(id);
const formError = () => $(dlg(), '[role="alert"]')?.textContent.trim();

async function openForm() {
  buttonByText(wrapper, 'New silence').click();
  await flush();
}

test('lists silences with what they match, their window, state and creator', async () => {
  api = mockApi(routes());
  await mountPanel();
  assert.deepEqual(lists()[0].query, { state: 'active', limit: '200' });
  const tags = (r) => $$(r, '.al-tag').map((t) => t.textContent);
  const deploy = rowFor('Deploy of web');
  assert.match(deploy.textContent, /rolling update/);
  assert.deepEqual(tags(deploy), ['rule: Restart loop', 'rule: #9', 'container ~ ^web-.*$', 'node: edge-1', 'label env=prod']);
  assert.ok($(deploy, '.badge-warning'));
  assert.equal($(deploy, '.badge').textContent, 'Active');
  assert.match(deploy.textContent, /\dh( \d+m)? left/);
  assert.match(deploy.textContent, /alice/);
  const scheduled = rowFor('Nightly backup');
  assert.equal($(scheduled, '.badge').textContent, 'Scheduled');
  assert.match(scheduled.textContent, /Starts in/);
  assert.deepEqual(tags(scheduled), ['rule name ~ (?i)cpu']);
  const ended = rowFor('Old window');
  assert.equal($(ended, '.badge').textContent, 'Ended');
  assert.match(ended.textContent, /Ended/);
  assert.equal(buttonByText(deploy, 'End now').textContent.trim(), 'End now');
  assert.ok(buttonByText(ended, 'Remove'));
});

test('shows loading, then an empty state; rule-name lookup failures are ignored', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/alerts/silences': async () => { await gate.promise; return { body: [] }; }, 'GET /api/admin/alerts/rules': { status: 500, body: { error: 'x' } } }));
  await mountPanel();
  assert.match(wrapper.text(), /Loading silences/);
  gate.release();
  await flush();
  assert.match(wrapper.text(), /Nothing is muted/);
  assert.equal($(wrapper, '[role="alert"]'), null);
});

test('errors (403, 500, network) show Try again; a retry loads the list', async () => {
  let fail = true;
  api = mockApi(routes({ 'GET /api/admin/alerts/silences': () => (fail ? { status: 403, body: { error: 'Administrator access required' } } : { body: silences() }) }));
  await mountPanel();
  assert.match($(wrapper, '[role="alert"]').textContent, /Administrator access required/);
  fail = false;
  buttonByText(wrapper, 'Try again').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.equal($$(wrapper, 'tbody tr').length, 3);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/alerts/silences': { networkError: true } }));
  await mountPanel();
  assert.match($(wrapper, '[role="alert"]').textContent, /server is unreachable/);
});

test('filter chips request their state; Scheduled maps to "pending"; a slow older answer is ignored', async () => {
  const slow = deferred();
  api = mockApi(routes({
    'GET /api/admin/alerts/silences': async (req) => {
      if (req.query.state === 'expired') {
        await slow.promise;
        return { body: [{ ...silences()[2], name: 'stale ended' }] };
      }
      return { body: req.query.state === 'pending' ? [silences()[1]] : silences() };
    },
  }));
  await mountPanel();
  assert.equal(buttonByText(wrapper, 'Active').getAttribute('aria-pressed'), 'true');
  buttonByText(wrapper, 'Ended').click();
  await flush(1);
  buttonByText(wrapper, 'Scheduled').click();
  await flush();
  assert.equal(lists().at(-1).query.state, 'pending');
  slow.release();
  await flush();
  assert.equal($$(wrapper, 'tbody tr').length, 1);
  assert.doesNotMatch(wrapper.text(), /stale ended/);
  assert.equal(buttonByText(wrapper, 'Scheduled').getAttribute('aria-pressed'), 'true');
});

test('the new-silence dialog opens focused on the name field and starts with sensible defaults', async () => {
  api = mockApi(routes());
  await mountPanel();
  await openForm();
  assert.equal(dlg().getAttribute('aria-labelledby'), 'al-silence-title');
  assert.equal(document.activeElement, field('al-silence-name'));
  assert.equal(field('al-silence-duration').value, '60');
  assert.deepEqual($$(dlg(), '.al-rule').map((r) => r.textContent.trim()), ['Restart loop', 'High CPU']);
});

test('the rule list is left out of the form when no rules could be loaded', async () => {
  api = mockApi(routes({ 'GET /api/admin/alerts/rules': { body: [] } }));
  await mountPanel();
  await openForm();
  assert.equal($(dlg(), 'fieldset'), null);
});

test('validation: a name, something to match, well-formed labels and at most eight of them', async () => {
  api = mockApi(routes({ 'POST /api/admin/alerts/silences': { status: 201, body: { id: 9 } } }));
  await mountPanel();
  await openForm();
  const form = dlg();

  submit(form);
  await flush();
  assert.equal(formError(), 'Give the silence a name.');

  setValue(field('al-silence-name'), 'Deploy');
  submit(form);
  await flush();
  assert.match(formError(), /Choose what to silence/);

  setValue(field('al-silence-labels'), 'env=prod\nbroken line');
  submit(form);
  await flush();
  assert.match(formError(), /"broken line" is not a label/);

  setValue(field('al-silence-labels'), Array.from({ length: 9 }, (_, i) => `k${i}=v`).join('\n'));
  submit(form);
  await flush();
  assert.match(formError(), /at most 8 labels/);
  assert.equal(api.callsTo('POST', '/api/admin/alerts/silences').length, 0);

  setValue(field('al-silence-labels'), 'env=prod');
  submit(form);
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/alerts/silences').length, 1, 'a valid form goes through');
});

test('a valid silence posts the exact payload, closes the dialog, toasts and reloads the list', async () => {
  api = mockApi(routes({ 'POST /api/admin/alerts/silences': (req) => ({ status: 201, body: { id: 9, name: req.json.name } }) }));
  await mountPanel();
  await openForm();
  setValue(field('al-silence-name'), '  Deploy of web  ');
  setValue(field('al-silence-container'), ' ^web-.*$ ');
  setValue(field('al-silence-rulename'), '(?i)crash');
  setValue(field('al-silence-node'), 'edge-1');
  setValue(field('al-silence-duration'), '240');
  setValue(field('al-silence-labels'), ' env = prod \nteam=billing');
  setValue(field('al-silence-reason'), ' rolling update ');
  const ruleBox = $$(dlg(), '.al-rule input')[0];
  setValue(ruleBox, true);
  await flush();
  submit(dlg());
  await flush();
  const [call] = api.callsTo('POST', '/api/admin/alerts/silences');
  assert.deepEqual(call.json, {
    name: 'Deploy of web',
    matcher: {
      rule_ids: [4],
      rule_name: '(?i)crash',
      container: '^web-.*$',
      node_id: 'edge-1',
      labels: { env: 'prod', team: 'billing' },
    },
    duration_minutes: 240,
    reason: 'rolling update',
  });
  assert.equal(dlg(), null);
  assert.equal(sharedState.toast.title, 'Silence created');
  assert.match(sharedState.toast.message, /Deploy of web/);
  assert.equal(lists().length, 2);
});

test('creating a silence while viewing "Ended" switches back to Active so it can be seen', async () => {
  api = mockApi(routes({ 'POST /api/admin/alerts/silences': { status: 201, body: { id: 9, name: 'x' } } }));
  await mountPanel();
  buttonByText(wrapper, 'Ended').click();
  await flush();
  await openForm();
  setValue(field('al-silence-name'), 'x');
  setValue(field('al-silence-node'), 'edge-1');
  submit(dlg());
  await flush();
  assert.equal(lists().at(-1).query.state, 'active');
  assert.equal(buttonByText(wrapper, 'Active').getAttribute('aria-pressed'), 'true');
});

test('server errors (400 bad pattern, 403, network) are shown in the dialog, which stays open with its values', async () => {
  let reply = { status: 400, body: { error: 'container pattern: invalid regular expression' } };
  api = mockApi(routes({ 'POST /api/admin/alerts/silences': () => reply }));
  await mountPanel();
  await openForm();
  setValue(field('al-silence-name'), 'x');
  setValue(field('al-silence-container'), '(');
  submit(dlg());
  await flush();
  assert.equal(formError(), 'container pattern: invalid regular expression');
  assert.equal(field('al-silence-container').value, '(');
  reply = { status: 403, body: { error: 'Administrator access required' } };
  submit(dlg());
  await flush();
  assert.equal(formError(), 'Administrator access required');
  reply = { networkError: true };
  submit(dlg());
  await flush();
  assert.match(formError(), /unreachable/);
  assert.equal(sharedState.toast.title, '');
});

test('while saving, the dialog cannot be dismissed and a second submit is ignored', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/admin/alerts/silences': async () => { await gate.promise; return { status: 201, body: { id: 1, name: 'x' } }; } }));
  await mountPanel();
  await openForm();
  setValue(field('al-silence-name'), 'x');
  setValue(field('al-silence-node'), 'edge-1');
  submit(dlg());
  await flush(1);
  assert.equal(buttonByText(dlg(), 'Creating').disabled, true);
  assert.equal(buttonByText(dlg(), 'Cancel').disabled, true);
  submit(dlg());
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  document.body.querySelector('.al-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  await flush(1);
  assert.ok(dlg(), 'still open');
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/alerts/silences').length, 1);
  assert.equal(dlg(), null);
});

test('Cancel, Escape and the backdrop close the form without sending anything; focus returns to the opener', async () => {
  api = mockApi(routes());
  await mountPanel();
  for (const how of ['cancel', 'escape', 'backdrop']) {
    const opener = buttonByText(wrapper, 'New silence');
    opener.focus();
    opener.click();
    await flush();
    assert.ok(dlg(), how);
    if (how === 'cancel') buttonByText(dlg(), 'Cancel').click();
    else if (how === 'escape') document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    else document.body.querySelector('.al-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
    await flush();
    assert.equal(dlg(), null, how);
    assert.equal(document.activeElement, buttonByText(wrapper, 'New silence'), `${how}: focus returned`);
  }
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});

test('reopening the form starts from a clean slate', async () => {
  api = mockApi(routes());
  await mountPanel();
  await openForm();
  setValue(field('al-silence-name'), 'left over');
  submit(dlg());
  await flush();
  assert.ok(formError());
  buttonByText(dlg(), 'Cancel').click();
  await flush();
  await openForm();
  assert.equal(field('al-silence-name').value, '');
  assert.equal(formError(), undefined);
});

test('ending a silence asks for confirmation first; Cancel sends nothing; Confirm deletes and reloads', async () => {
  api = mockApi(routes({ 'DELETE /api/admin/alerts/silences/:id': { status: 204 } }));
  await mountPanel();
  buttonByText(rowFor('Deploy of web'), 'End now').click();
  await flush();
  assert.match(alertDialog().textContent, /End “Deploy of web”\?/);
  assert.match(alertDialog().textContent, /delivered again from now on/);
  assert.equal(document.activeElement.textContent.trim(), 'Cancel', 'focus starts on the safe button');
  buttonByText(alertDialog(), 'Cancel').click();
  await flush();
  assert.equal(alertDialog(), null);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);

  buttonByText(rowFor('Deploy of web'), 'End now').click();
  await flush();
  buttonByText(alertDialog(), 'Confirm').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/admin/alerts/silences/1').length, 1);
  assert.equal(sharedState.toast.message, 'Silence removed');
  assert.equal(alertDialog(), null);
  assert.equal(lists().length, 2);
});

test('removing an already ended silence uses its own wording; Escape dismisses the confirmation', async () => {
  api = mockApi(routes());
  await mountPanel();
  buttonByText(rowFor('Old window'), 'Remove').click();
  await flush();
  assert.match(alertDialog().textContent, /Remove “Old window”\?/);
  assert.match(alertDialog().textContent, /only removes it from the list/);
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(alertDialog(), null);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
});

test('a failed removal raises an error toast; Confirm cannot be double-clicked', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'DELETE /api/admin/alerts/silences/:id': async () => { await gate.promise; return { status: 404, body: { error: 'Silence not found' } }; } }));
  await mountPanel();
  buttonByText(rowFor('Deploy of web'), 'End now').click();
  await flush();
  buttonByText(alertDialog(), 'Confirm').click();
  await flush(1);
  assert.equal(buttonByText(alertDialog(), 'Working').disabled, true);
  buttonByText(alertDialog(), 'Working').click();
  gate.release();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 1);
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'Silence not found');
  assert.equal(lists().length, 1, 'no reload after a failure');
});

test('relative times tick every 30 seconds and the timer is cleared on unmount', async () => {
  mock.timers.enable({ apis: ['setInterval', 'Date'], now: Date.now() });
  const soon = { ...silences()[0], ends_at: new Date(Date.now() + 100_000).toISOString() };
  api = mockApi(routes({ 'GET /api/admin/alerts/silences': { body: [soon] } }));
  await mountPanel();
  assert.match(rowFor('Deploy of web').textContent, /2m left/);
  mock.timers.tick(60_000);
  await flush();
  assert.match(rowFor('Deploy of web').textContent, /1m left/);
  wrapper.unmount();
  wrapper = null;
  assert.doesNotThrow(() => mock.timers.tick(60_000));
});

test('unmounting while the list is loading ignores the late answer', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/alerts/silences': async () => { await gate.promise; return { body: silences() }; } }));
  await mountPanel();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
});
