import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import ChannelsPanel from '../../../src/features/alerting/ChannelsPanel.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const ntfy = (over = {}) => ({
  id: 'ntfy',
  label: 'ntfy',
  kind: 'native',
  configured: true,
  note: '',
  fields: [
    { name: 'url', label: 'Server URL', required: true, value: 'https://ntfy.sh', has_value: true },
    { name: 'topic', label: 'Topic', required: true, value: '', has_value: false },
    { name: 'token', label: 'Access token', secret: true, has_value: true, help: 'Optional' },
  ],
  ...over,
});
const slack = () => ({ id: 'slack', label: 'Slack', kind: 'settings', configured: false, note: 'Configured under Settings.', fields: [] });
const telegram = () => ({
  id: 'telegram',
  label: 'Telegram',
  kind: 'native',
  configured: false,
  fields: [{ name: 'bot_token', label: 'Bot token', required: true, secret: true, has_value: false }, { name: 'chat_id', label: 'Chat ID', required: true, value: '', has_value: false }],
});

function routes(over = {}) {
  return { 'GET /api/admin/alerts/channels': { body: [ntfy({ fields: ntfy().fields.map((f) => (f.name === 'topic' ? { ...f, value: 'alerts', has_value: true } : f)) }), slack(), telegram()] }, ...over };
}

async function mountPanel() {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(ChannelsPanel, { attachTo: document.body });
  await flush();
}

const card = (label) => $$(wrapper, 'article').find((a) => a.getAttribute('aria-label') === label);
const status = (label) => $(card(label), '[role="status"]')?.textContent.trim();

test('shows a loading state, then one card per channel with its configuration status', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/alerts/channels': async () => { await gate.promise; return { body: [ntfy(), slack()] }; } }));
  await mountPanel();
  assert.match(wrapper.text(), /Loading channels/);
  assert.equal(buttonByText(wrapper, 'Refreshing').disabled, true);
  gate.release();
  await flush();
  assert.equal($$(wrapper, 'article').length, 2);
  assert.match(card('ntfy').textContent, /Configured/);
  assert.match(card('Slack').textContent, /Not configured/);
  assert.match(card('Slack').textContent, /Configured under Settings/);
});

test('native channels get a form; secrets are never prefilled and say that a value is saved', async () => {
  api = mockApi(routes());
  await mountPanel();
  const url = $(card('ntfy'), '#al-ch-ntfy-url');
  assert.equal(url.value, 'https://ntfy.sh');
  assert.equal(url.type, 'text');
  const token = $(card('ntfy'), '#al-ch-ntfy-token');
  assert.equal(token.type, 'password');
  assert.equal(token.value, '');
  assert.equal(token.placeholder, 'Saved. Type to replace it');
  assert.equal($(card('Telegram'), '#al-ch-telegram-bot_token').placeholder, '');
  assert.equal($(card('Slack'), 'form'), null, 'settings-managed channels only offer a test');
  assert.ok(buttonByText(card('Slack'), 'Send test'));
});

test('load errors (500, 403, network) show an alert and Try again reloads', async () => {
  let fail = true;
  api = mockApi(routes({ 'GET /api/admin/alerts/channels': () => (fail ? { status: 403, body: { error: 'Administrator access required' } } : { body: [slack()] }) }));
  await mountPanel();
  const alert = $(wrapper, '[role="alert"]');
  assert.match(alert.textContent, /Could not load the channels/);
  assert.match(alert.textContent, /Administrator access required/);
  fail = false;
  buttonByText(alert, 'Try again').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.equal($$(wrapper, 'article').length, 1);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/alerts/channels': { networkError: true } }));
  await mountPanel();
  assert.match($(wrapper, '[role="alert"]').textContent, /server is unreachable/);
});

test('saving without a required value names the missing field and sends nothing', async () => {
  api = mockApi(routes());
  await mountPanel();
  const form = $(card('Telegram'), 'form');
  submit(form);
  await flush();
  assert.equal(status('Telegram'), 'Fill in: Bot token, Chat ID.');
  setValue($(form, '#al-ch-telegram-bot_token'), '123:abc');
  submit(form);
  await flush();
  assert.equal(status('Telegram'), 'Fill in: Chat ID.');
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 0);
});

test('saving unchanged values says there is nothing to save', async () => {
  api = mockApi(routes());
  await mountPanel();
  submit($(card('ntfy'), 'form'));
  await flush();
  assert.equal(status('ntfy'), 'Nothing to save.');
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 0);
});

test('saving sends only what changed (typed secrets included), shows the new state and toasts', async () => {
  api = mockApi(routes({
    'PUT /api/admin/alerts/channels/:id': (req) => ({ body: ntfy({ fields: ntfy().fields.map((f) => (f.name === 'url' ? { ...f, value: req.json.values.url } : { ...f, ...(f.name === 'topic' ? { value: 'alerts', has_value: true } : {}) })) }) }),
  }));
  await mountPanel();
  const form = $(card('ntfy'), 'form');
  setValue($(form, '#al-ch-ntfy-url'), ' https://ntfy.example.com ');
  setValue($(form, '#al-ch-ntfy-token'), 'tk_new');
  submit(form);
  await flush();
  const [call] = api.callsTo('PUT', '/api/admin/alerts/channels/ntfy');
  assert.deepEqual(call.json, { values: { url: 'https://ntfy.example.com', token: 'tk_new' } });
  assert.equal(status('ntfy'), 'Saved.');
  assert.equal(sharedState.toast.title, 'Saved');
  assert.equal($(card('ntfy'), '#al-ch-ntfy-url').value, 'https://ntfy.example.com');
  assert.equal($(card('ntfy'), '#al-ch-ntfy-token').value, '', 'the typed secret is cleared after saving');
});

test('a rejected save (400, 403, network) is shown on the card and the typed values stay', async () => {
  let reply = { status: 400, body: { error: 'URL must be https' } };
  api = mockApi(routes({ 'PUT /api/admin/alerts/channels/:id': () => reply }));
  await mountPanel();
  const form = $(card('ntfy'), 'form');
  setValue($(form, '#al-ch-ntfy-url'), 'http://bad');
  submit(form);
  await flush();
  assert.equal(status('ntfy'), 'URL must be https');
  assert.equal($(form, '#al-ch-ntfy-url').value, 'http://bad');
  assert.equal(sharedState.toast.title, '');
  reply = { status: 403, body: { error: 'Forbidden' } };
  submit(form);
  await flush();
  assert.equal(status('ntfy'), 'Forbidden');
  reply = { networkError: true };
  submit(form);
  await flush();
  assert.match(status('ntfy'), /unreachable/);
  assert.equal($(card('ntfy'), '.al-bad') !== null, true);
});

test('Save is disabled while a save runs so a double submit sends one request', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'PUT /api/admin/alerts/channels/:id': async () => { await gate.promise; return { body: ntfy() }; } }));
  await mountPanel();
  const form = $(card('ntfy'), 'form');
  setValue($(form, '#al-ch-ntfy-url'), 'https://other');
  submit(form);
  await flush(1);
  assert.equal(buttonByText(card('ntfy'), 'Save').disabled, true);
  assert.equal(buttonByText(card('ntfy'), 'Send test').disabled, true);
  submit(form);
  gate.release();
  await flush();
  assert.equal(api.callsTo('PUT', '/api/admin/alerts/channels/ntfy').length, 1);
});

test('Send test posts to the saved channel and reports the destination; it is off for unconfigured channels', async () => {
  api = mockApi(routes({ 'POST /api/admin/alerts/channels/:id/test': { body: { target: 'ntfy.sh/alerts' } } }));
  await mountPanel();
  assert.equal(buttonByText(card('Telegram'), 'Send test').disabled, true);
  buttonByText(card('ntfy'), 'Send test').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/alerts/channels/ntfy/test').length, 1);
  assert.equal(status('ntfy'), 'Test message delivered to ntfy.sh/alerts.');
  assert.ok($(card('ntfy'), '.al-ok'));
});

test('a failing test (502, network) shows the reason; the button is busy while it runs', async () => {
  const gate = deferred();
  let reply = { status: 502, body: { error: 'ntfy.sh answered 401' } };
  api = mockApi(routes({ 'POST /api/admin/alerts/channels/:id/test': async () => { await gate.promise; return reply; } }));
  await mountPanel();
  buttonByText(card('ntfy'), 'Send test').click();
  await flush(1);
  assert.equal(buttonByText(card('ntfy'), 'Sending').disabled, true);
  buttonByText(card('ntfy'), 'Sending').click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/alerts/channels/ntfy/test').length, 1);
  assert.equal(status('ntfy'), 'ntfy.sh answered 401');
  assert.ok($(card('ntfy'), '.al-bad'));

  reply = { networkError: true };
  buttonByText(card('ntfy'), 'Send test').click();
  await flush();
  assert.match(status('ntfy'), /unreachable/);
});

test('Remove needs confirmation: Cancel sends nothing, Confirm deletes the saved settings', async () => {
  api = mockApi(routes({ 'DELETE /api/admin/alerts/channels/:id': { body: ntfy({ configured: false, fields: ntfy().fields.map((f) => ({ ...f, has_value: false, value: f.secret ? undefined : '' })) }) } }));
  await mountPanel();
  assert.equal(buttonByText(card('Slack'), 'Remove'), undefined);
  assert.equal(buttonByText(card('Telegram'), 'Remove'), undefined, 'nothing stored, nothing to remove');
  buttonByText(card('ntfy'), 'Remove').click();
  await flush();
  buttonByText(card('ntfy'), 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);

  buttonByText(card('ntfy'), 'Remove').click();
  await flush();
  buttonByText(card('ntfy'), 'Confirm remove').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/admin/alerts/channels/ntfy').length, 1);
  assert.equal(status('ntfy'), 'Settings removed.');
  assert.match(card('ntfy').textContent, /Not configured/);
  assert.equal(buttonByText(card('ntfy'), 'Remove'), undefined);
});

test('a failed removal is shown and the stored settings stay', async () => {
  api = mockApi(routes({ 'DELETE /api/admin/alerts/channels/:id': { status: 500, body: { error: 'could not delete' } } }));
  await mountPanel();
  buttonByText(card('ntfy'), 'Remove').click();
  await flush();
  buttonByText(card('ntfy'), 'Confirm remove').click();
  await flush();
  assert.equal(status('ntfy'), 'could not delete');
  assert.match(card('ntfy').textContent, /Configured/);
  assert.ok(buttonByText(card('ntfy'), 'Remove'), 'confirmation closed, button available again');
});

test('Refresh reloads the channels and discards an answer that arrives after unmounting', async () => {
  api = mockApi(routes());
  await mountPanel();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/alerts/channels').length, 2);
  wrapper.unmount();
  api.restore();

  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/alerts/channels': async () => { await gate.promise; return { body: [slack()] }; } }));
  await mountPanel();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
});
