import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import TokensCard from '../../../src/features/identity/TokensCard.vue';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { deferred, $, $$, buttonByText, flush, installClipboard, mountWithRouter, removeClipboard, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  removeClipboard();
  resetState();
});

const future = (days) => new Date(Date.now() + days * 86_400_000).toISOString();
const tokenRows = () => [
  { id: 11, name: 'ci job', prefix: 'lh_abc', scopes: ['read', 'write'], expires_at: future(30), allowed_cidrs: ['10.0.0.0/8'], last_used_at: new Date().toISOString(), last_used_ip: '10.1.1.1' },
  { id: 12, name: 'old script', prefix: 'lh_old', legacy: true, scopes: ['read'], expires_at: null, allowed_cidrs: [] },
];

async function mountCard(props = {}) {
  signIn();
  const mounted = await mountWithRouter(TokensCard, { props });
  wrapper = mounted.wrapper;
  return mounted;
}

const nameInput = () => $(wrapper, '#idn-token-name');
const formError = () => $(wrapper, 'form [role="alert"]')?.textContent.trim();
const dataRows = () => $$(wrapper, 'tbody tr');
const scopeBox = (label) => $$(wrapper, '.idn-scope-list label').find((l) => l.textContent.startsWith(label)).querySelector('input');

test('renders the token list with scopes, expiry, networks and last-used information', async () => {
  api = mockApi({ 'GET /api/tokens': { body: tokenRows() } });
  await mountCard();
  const [first, second] = dataRows();
  assert.match(first.textContent, /ci job/);
  assert.match(first.textContent, /lh_abc/);
  assert.match(first.textContent, /Expires in 30 days/);
  assert.match(first.textContent, /10\.0\.0\.0\/8/);
  assert.match(first.textContent, /10\.1\.1\.1/);
  assert.match(second.textContent, /Legacy/);
  assert.match(second.textContent, /Never expires/);
  assert.match(second.textContent, /Any/);
  assert.match(second.textContent, /Never/);
  assert.equal($(wrapper, '#idn-token-password'), null, 'no password field without MFA');
});

test('shows loading, empty and error states for the list', async () => {
  const gate = deferred();
  api = mockApi({ 'GET /api/tokens': async () => { await gate.promise; return { body: [] }; } });
  await mountCard();
  assert.match(wrapper.text(), /Loading tokens/);
  gate.release();
  await flush();
  assert.match(wrapper.text(), /You have no personal access tokens/);
  wrapper.unmount();
  api.restore();

  api = mockApi({ 'GET /api/tokens': { status: 403, body: { error: 'mfa' } } });
  await mountCard();
  assert.match($(wrapper, '[role="alert"]').textContent, /Finish setting up two-factor authentication to manage tokens/);
  wrapper.unmount();
  api.restore();

  api = mockApi({ 'GET /api/tokens': { status: 500, body: { error: 'boom' } } });
  await mountCard();
  assert.equal($(wrapper, '[role="alert"]').textContent.trim(), 'boom');
  wrapper.unmount();
  api.restore();

  api = mockApi({ 'GET /api/tokens': { networkError: true } });
  await mountCard();
  assert.match($(wrapper, '[role="alert"]').textContent, /server is unreachable/);
  wrapper = null;
});

test('the create button stays disabled until a name is typed and a blank submit is rejected', async () => {
  api = mockApi({ 'GET /api/tokens': { body: [] } });
  await mountCard();
  assert.equal(buttonByText(wrapper, 'Create token').disabled, true);
  setValue(nameInput(), '   ');
  await flush();
  assert.equal(buttonByText(wrapper, 'Create token').disabled, true);
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(formError(), 'Token name is required.');
  setValue(nameInput(), 'robot');
  await flush();
  assert.equal(buttonByText(wrapper, 'Create token').disabled, false);
  assert.equal(api.callsTo('POST', '/api/tokens').length, 0);
});

test('invalid allowed networks are rejected locally with a specific message', async () => {
  api = mockApi({ 'GET /api/tokens': { body: [] } });
  await mountCard();
  setValue(nameInput(), 'robot');
  setValue($(wrapper, '#idn-token-networks'), '10.0.0.1\nnot-an-ip');
  submit($(wrapper, 'form'));
  await flush();
  assert.match(formError(), /"not-an-ip" is not an IP address or CIDR range/);
  setValue($(wrapper, '#idn-token-networks'), '0.0.0.0/0');
  submit($(wrapper, 'form'));
  await flush();
  assert.match(formError(), /would allow every address/);
  assert.equal(api.callsTo('POST', '/api/tokens').length, 0);
});

test('creating a token posts the exact payload, shows the secret once with MCP config, and reloads the list', async () => {
  let list = [];
  api = mockApi({
    'GET /api/tokens': () => ({ body: list }),
    'POST /api/tokens': (req) => {
      list = [{ id: 1, name: req.json.name, prefix: 'lh_new', scopes: req.json.scopes, expires_at: future(30), allowed_cidrs: [] }];
      return { status: 201, body: { id: 1, name: req.json.name, token: 'lh_SECRET_VALUE' } };
    },
  });
  const writes = installClipboard();
  await mountCard();

  setValue(nameInput(), '  Cursor IDE ');
  setValue($(wrapper, '#idn-token-expiry'), '30');
  setValue(scopeBox('Write'), true);
  setValue(scopeBox('Exec'), true);
  setValue($(wrapper, '#idn-token-networks'), '10.0.0.0/8\n203.0.113.7, 10.0.0.0/8');
  await flush();
  submit($(wrapper, 'form'));
  await flush();

  const [call] = api.callsTo('POST', '/api/tokens');
  assert.deepEqual(call.json, {
    name: 'Cursor IDE',
    scopes: ['read', 'write', 'exec'],
    expires_in_days: 30,
    allowed_cidrs: ['10.0.0.0/8', '203.0.113.7'],
  });
  assert.equal('password' in call.json, false);
  assert.equal($(wrapper, '[aria-label="New token"]').textContent, 'lh_SECRET_VALUE');
  assert.match(wrapper.text(), /Token “Cursor IDE” created/);
  assert.match($(wrapper, 'pre').textContent, /Bearer lh_SECRET_VALUE/);
  assert.match($(wrapper, 'pre').textContent, /http:\/\/localhost:8000\/api\/mcp\/sse/);
  assert.equal($(wrapper, '#idn-token-name'), null, 'the form is replaced while the secret is displayed');
  assert.equal(dataRows().length, 1, 'list reloaded');

  buttonByText(wrapper, 'Copy token').click();
  await flush();
  assert.deepEqual(writes, ['lh_SECRET_VALUE']);
  assert.equal(sharedState.toast.title, 'Copied');
  buttonByText(wrapper, 'Copy configuration').click();
  await flush();
  assert.match(writes[1], /lighthouse-mcp/);

  buttonByText(wrapper, 'Done').click();
  await flush();
  assert.doesNotMatch(wrapper.html(), /lh_SECRET_VALUE/, 'the secret is never shown again');
  assert.equal(nameInput().value, '', 'form was reset');
  assert.equal(scopeBox('Write').checked, false);
  assert.equal(scopeBox('Read').disabled, true);
});

test('copy failures are reported instead of failing silently', async () => {
  api = mockApi({
    'GET /api/tokens': { body: [] },
    'POST /api/tokens': { status: 201, body: { id: 1, name: 'x', token: 'lh_tok' } },
  });
  installClipboard(async () => { throw new Error('denied'); });
  await mountCard();
  setValue(nameInput(), 'x');
  submit($(wrapper, 'form'));
  await flush();
  buttonByText(wrapper, 'Copy token').click();
  await flush();
  assert.equal(sharedState.toast.title, 'Copy failed');
  assert.equal(sharedState.toast.type, 'error');
});

test('with two-factor authentication on, the password is required, sent, and a wrong one is shown without signing out', async () => {
  api = mockApi({
    'GET /api/tokens': { body: [] },
    'POST /api/tokens': (req) => (req.json.password === 'right'
      ? { status: 201, body: { id: 2, name: 'x', token: 'lh_ok' } }
      : { status: 401, body: { error: 'Current password is incorrect' } }),
  });
  await mountCard({ mfaEnabled: true });
  assert.ok($(wrapper, '#idn-token-password'));
  setValue(nameInput(), 'x');
  setValue($(wrapper, '#idn-token-password'), 'wrong');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(formError(), 'Current password is incorrect');
  assert.ok(secureStorage.getItem('token'), 'a credential 401 does not end the session');
  assert.equal(api.callsTo('POST', '/api/tokens').length, 1, 'not retried');
  assert.equal(api.callsTo('POST', '/api/tokens')[0].json.password, 'wrong');

  setValue($(wrapper, '#idn-token-password'), 'right');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal($(wrapper, '[aria-label="New token"]').textContent, 'lh_ok');
});

test('server validation errors, 403 and network failures are shown and the form keeps its values', async () => {
  let reply = { status: 400, body: { error: 'name already in use' } };
  api = mockApi({ 'GET /api/tokens': { body: [] }, 'POST /api/tokens': () => reply });
  await mountCard();
  setValue(nameInput(), 'dup');
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(formError(), 'name already in use');
  assert.equal(nameInput().value, 'dup');

  reply = { status: 403, body: { error: 'Two-factor authentication required' } };
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(formError(), 'Two-factor authentication required');

  reply = { networkError: true };
  submit($(wrapper, 'form'));
  await flush();
  assert.match(formError(), /unreachable/);
  assert.equal($(wrapper, '[aria-label="New token"]'), null);
  assert.equal(buttonByText(wrapper, 'Create token').disabled, false);
});

test('a second submit while creating is ignored and the button shows the busy state', async () => {
  const gate = deferred();
  api = mockApi({
    'GET /api/tokens': { body: [] },
    'POST /api/tokens': async () => { await gate.promise; return { status: 201, body: { id: 1, name: 'x', token: 'lh_t' } }; },
  });
  await mountCard();
  setValue(nameInput(), 'x');
  submit($(wrapper, 'form'));
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Creating').disabled, true);
  submit($(wrapper, 'form'));
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/tokens').length, 1);
});

test('revoking needs confirmation: Cancel sends nothing, Confirm deletes and reloads', async () => {
  let list = tokenRows();
  api = mockApi({
    'GET /api/tokens': () => ({ body: list }),
    'DELETE /api/tokens/:id': () => {
      list = list.slice(1);
      return { status: 204 };
    },
  });
  await mountCard();
  $(dataRows()[0], '[aria-label="Revoke token ci job"]').click();
  await flush();
  assert.ok(buttonByText(dataRows()[0], 'Confirm revoke'));
  buttonByText(dataRows()[0], 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
  assert.equal(buttonByText(dataRows()[0], 'Confirm revoke'), undefined);

  $(dataRows()[0], '[aria-label="Revoke token ci job"]').click();
  await flush();
  buttonByText(dataRows()[0], 'Confirm revoke').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/tokens/11').length, 1);
  assert.equal(dataRows().length, 1);
  assert.equal(sharedState.toast.title, 'Token revoked');
});

test('a failed revoke is reported with an error toast and the token stays listed', async () => {
  api = mockApi({ 'GET /api/tokens': { body: tokenRows() }, 'DELETE /api/tokens/:id': { status: 403, body: { error: 'forbidden' } } });
  await mountCard();
  $(dataRows()[0], '[aria-label="Revoke token ci job"]').click();
  await flush();
  buttonByText(dataRows()[0], 'Confirm revoke').click();
  await flush();
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'forbidden');
  assert.equal(dataRows().length, 2);
});

test('Refresh reloads the list', async () => {
  api = mockApi({ 'GET /api/tokens': { body: [] } });
  await mountCard();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/tokens').length, 2);
});
