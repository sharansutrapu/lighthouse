import '../../helpers/dom.js';
import test, { afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import ExplainPanel from '../../../src/features/access/ExplainPanel.vue';
import { $, $$, buttonByText, deferred, flush, resetState, setValue, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  mock.timers.reset();
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const accounts = () => [
  { id: 1, username: 'root', is_admin: true, is_active: true },
  { id: 2, username: 'bob', is_admin: false, team: 'Ops', is_active: true },
  { id: 3, username: 'eve', is_admin: false, is_active: false },
];
const explanation = (over = {}) => ({
  user: { id: 2, username: 'bob', is_admin: false, is_active: true, is_restricted: true, team: { name: 'Ops' } },
  container: { name: 'web', is_platform: false, is_excluded: false, is_remote: false, node_id: '' },
  warnings: null,
  capabilities: [
    { capability: 'view', label: 'See the container', allowed: true, summary: 'ok', reasons: [{ status: 'pass', message: 'Matches pattern web' }] },
    { capability: 'delete', label: 'Delete the container', allowed: false, summary: 'Delete needs permission', reasons: [{ status: 'pass', message: 'Container is visible' }, { status: 'fail', message: 'Missing the delete permission' }] },
  ],
  patterns: [
    { raw: 'web', source: 'team', regex: '^web$', valid: true, matches_container: true },
    { raw: '(', source: 'user', valid: false, error: 'missing closing )' },
  ],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/admin/access/users': { body: { users: accounts() } },
    'GET /api/admin/access/containers': { body: { containers: [{ name: 'web', node_id: '' }, { name: 'db', node_id: '' }] } },
    'GET /api/admin/access/explain': { body: explanation() },
    ...over,
  };
}

async function mountPanel() {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(ExplainPanel, { attachTo: document.body });
  await flush();
}

const pick = async (name) => {
  buttonByText($(wrapper, '.acc-pick'), name).click();
  await flush();
};
const typeContainer = async (value) => {
  setValue($(wrapper, '#ex-container'), value);
  await flush();
};

test('loads accounts and container suggestions on open and lists each account with its role or team', async () => {
  api = mockApi(routes());
  await mountPanel();
  assert.equal(api.callsTo('GET', '/api/admin/access/users')[0].query.limit, '20');
  assert.equal(api.callsTo('GET', '/api/admin/access/users')[0].query.q, undefined);
  const items = $$(wrapper, '.acc-pick-item').map((b) => b.textContent.replace(/\s+/g, ' ').trim());
  assert.deepEqual(items, ['rootadministrator', 'bobteam Ops', 'eveno team \u00b7 deactivated']);
  assert.deepEqual($$(wrapper, '#ex-container-options option').map((o) => o.value), ['db', 'web']);
});

test('an empty account search says no account matches; a failure shows an alert', async () => {
  api = mockApi(routes({ 'GET /api/admin/access/users': { body: { users: [] } } }));
  await mountPanel();
  assert.match(wrapper.text(), /No account matches/);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/access/users': { status: 403, body: { error: 'Administrator access required' } } }));
  await mountPanel();
  assert.equal($(wrapper, '.acc-field-error').textContent.trim(), 'Administrator access required');
  assert.doesNotMatch(wrapper.text(), /No account matches/);
});

test('typing in the search box is debounced into one request with the encoded query', async () => {
  api = mockApi(routes());
  await mountPanel();
  mock.timers.enable({ apis: ['setTimeout'] });
  const input = $(wrapper, '#ex-user-search');
  for (const value of ['b', 'bo', 'bo b']) setValue(input, value);
  mock.timers.tick(200);
  assert.equal(api.callsTo('GET', '/api/admin/access/users').length, 1, 'not yet');
  mock.timers.tick(100);
  mock.timers.reset();
  await flush();
  const calls = api.callsTo('GET', '/api/admin/access/users');
  assert.equal(calls.length, 2);
  assert.equal(calls[1].query.q, 'bo b');
});

test('unmounting cancels a pending search', async () => {
  api = mockApi(routes());
  await mountPanel();
  mock.timers.enable({ apis: ['setTimeout'] });
  setValue($(wrapper, '#ex-user-search'), 'bob');
  wrapper.unmount();
  wrapper = null;
  mock.timers.tick(1000);
  mock.timers.reset();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/access/users').length, 1);
});

test('a slower search answer never replaces a newer one', async () => {
  const slow = deferred();
  api = mockApi(routes({
    'GET /api/admin/access/users': async (req) => {
      if (req.query.q === 'old') {
        await slow.promise;
        return { body: { users: [{ id: 9, username: 'stale-user', is_active: true }] } };
      }
      return { body: { users: req.query.q === 'new' ? [{ id: 8, username: 'fresh-user', is_active: true }] : accounts() } };
    },
  }));
  await mountPanel();
  mock.timers.enable({ apis: ['setTimeout'] });
  setValue($(wrapper, '#ex-user-search'), 'old');
  mock.timers.tick(250);
  setValue($(wrapper, '#ex-user-search'), 'new');
  mock.timers.tick(250);
  mock.timers.reset();
  await flush();
  slow.release();
  await flush();
  assert.match(wrapper.text(), /fresh-user/);
  assert.doesNotMatch(wrapper.text(), /stale-user/);
});

test('container list notes: truncated, partial and failed', async () => {
  api = mockApi(routes({ 'GET /api/admin/access/containers': { body: { containers: [], truncated: true } } }));
  await mountPanel();
  assert.match($(wrapper, '.acc-field-help').textContent, /Only part of the container list is suggested/);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/access/containers': { body: { containers: [], partial: true, unavailable_nodes: ['edge-1', 'edge-2'] } } }));
  await mountPanel();
  assert.match($(wrapper, '.acc-field-help').textContent, /edge-1, edge-2 are not listed/);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/access/containers': { status: 500, body: { error: 'x' } } }));
  await mountPanel();
  assert.match($(wrapper, '.acc-field-help').textContent, /could not be loaded; type a container name or ID/);
});

test('Explain needs both an account and a container; the chosen account is shown', async () => {
  api = mockApi(routes());
  await mountPanel();
  const button = () => buttonByText(wrapper, 'Explain access');
  assert.equal(button().disabled, true);
  assert.match(wrapper.text(), /Pick an account to explain/);
  await pick('bob');
  assert.match(wrapper.text(), /Account: bob/);
  assert.equal(button().disabled, true, 'no container yet');
  await typeContainer('   ');
  assert.equal(button().disabled, true, 'a blank container is not enough');
  await typeContainer('web');
  assert.equal(button().disabled, false);
  assert.equal($$(wrapper, '.acc-pick-item').find((b) => b.textContent.includes('bob')).getAttribute('aria-pressed'), 'true');
});

test('Explain sends the account and trimmed container, then shows the headline, badges and reasons', async () => {
  api = mockApi(routes());
  await mountPanel();
  await pick('bob');
  await typeContainer('  web ');
  buttonByText(wrapper, 'Explain access').click();
  await flush();
  assert.deepEqual(api.callsTo('GET', '/api/admin/access/explain')[0].query, { user_id: '2', container: 'web' });
  assert.equal($(wrapper, '#ex-headline').textContent, 'bob can do 1 of 2 things with web');
  const badges = $$(wrapper, 'section .badge').map((b) => b.textContent.trim());
  assert.ok(badges.includes('team Ops'));
  assert.ok(badges.includes('limited by patterns'));
  assert.equal($$(wrapper, '.acc-notes').length, 0, 'null warnings are tolerated');
  const caps = $$(wrapper, '.acc-cap');
  assert.equal(caps.length, 2);
  assert.ok(caps[0].classList.contains('is-allowed'));
  assert.ok(caps[1].classList.contains('is-denied'));
  assert.match(caps[1].textContent, /Missing the delete permission/, 'the failing requirement summarises a denial');
});

test('denied capabilities start expanded with their reason chain; allowed ones start collapsed', async () => {
  api = mockApi(routes());
  await mountPanel();
  await pick('bob');
  await typeContainer('web');
  buttonByText(wrapper, 'Explain access').click();
  await flush();
  const toggles = $$(wrapper, '.acc-cap-toggle');
  assert.equal(toggles[0].getAttribute('aria-expanded'), 'false');
  assert.equal(toggles[1].getAttribute('aria-expanded'), 'true');
  const reasons = $$(wrapper, '#ex-cap-delete li').map((li) => li.textContent.replace(/\s+/g, ' ').trim());
  assert.deepEqual(reasons, ['\u2713Requirement met: Container is visible', '\u2715Requirement not met: Missing the delete permission']);
  toggles[0].click();
  await flush();
  assert.ok($(wrapper, '#ex-cap-view'));
  buttonByText(wrapper, 'Collapse all').click();
  await flush();
  assert.equal($$(wrapper, '.acc-reasons').length, 0);
  buttonByText(wrapper, 'Expand all').click();
  await flush();
  assert.equal($$(wrapper, '.acc-reasons').length, 2);
});

test('the pattern table marks matching, non-matching and ignored patterns', async () => {
  api = mockApi(routes());
  await mountPanel();
  await pick('bob');
  await typeContainer('web');
  buttonByText(wrapper, 'Explain access').click();
  await flush();
  const rows = $$(wrapper, '.acc-table tbody tr');
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /team Ops/);
  assert.match(rows[0].textContent, /\^web\$/);
  assert.equal($(rows[0], '.badge-success').textContent, 'yes');
  assert.match(rows[1].textContent, /account/);
  assert.match(rows[1].textContent, /ignored: missing closing \)/);
});

test('administrators have no patterns; platform, excluded and remote containers are flagged, and warnings are listed', async () => {
  api = mockApi(routes({
    'GET /api/admin/access/explain': {
      body: explanation({
        user: { id: 1, username: 'root', is_admin: true, is_active: false, is_restricted: false },
        container: { name: 'lighthouse', is_platform: true, is_excluded: true, is_remote: true, node_id: 'edge-1' },
        warnings: ['This account is deactivated'],
        patterns: [],
      }),
    },
  }));
  await mountPanel();
  await pick('root');
  await typeContainer('lighthouse');
  buttonByText(wrapper, 'Explain access').click();
  await flush();
  const text = $(wrapper, 'section').textContent;
  for (const expected of ['administrator', 'deactivated', 'LightHouse platform container', 'in EXCLUDE_CONTAINERS', 'on node edge-1', 'This account is deactivated', 'administrators are not limited by patterns']) {
    assert.match(text, new RegExp(expected));
  }
  assert.match($(wrapper, '#ex-headline').textContent, /on edge-1/);
});

test('a container name that exists on several nodes asks which node is meant', async () => {
  api = mockApi(routes({ 'GET /api/admin/access/containers': { body: { containers: [{ name: 'web', node_id: 'edge-1' }, { name: 'web', node_id: 'edge-2' }, { name: 'db', node_id: 'edge-1' }] } } }));
  await mountPanel();
  assert.equal($(wrapper, '#ex-node'), null);
  await typeContainer('web');
  assert.deepEqual($$(wrapper, '#ex-node option').map((o) => o.value), ['edge-1', 'edge-2']);
  assert.equal($(wrapper, '#ex-node').value, 'edge-1');
  await pick('bob');
  setValue($(wrapper, '#ex-node'), 'edge-2');
  await flush();
  buttonByText(wrapper, 'Explain access').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/access/explain')[0].query.node_id, 'edge-2');
  await typeContainer('db');
  assert.equal($(wrapper, '#ex-node'), null, 'only one node: no choice to make');
});

test('Enter in the container field explains, but only when the form is complete', async () => {
  api = mockApi(routes());
  await mountPanel();
  const input = $(wrapper, '#ex-container');
  setValue(input, 'web');
  input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/access/explain').length, 0, 'no account chosen yet');
  await pick('bob');
  input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/access/explain').length, 1);
});

test('errors (404, 403, network) are shown and a previous result is removed', async () => {
  let reply = { body: explanation() };
  api = mockApi(routes({ 'GET /api/admin/access/explain': () => reply }));
  await mountPanel();
  await pick('bob');
  await typeContainer('web');
  buttonByText(wrapper, 'Explain access').click();
  await flush();
  assert.ok($(wrapper, '#ex-headline'));
  for (const bad of [{ status: 404, body: { error: 'No such container' } }, { status: 403, body: { error: 'Administrator access required' } }, { networkError: true }]) {
    reply = bad;
    buttonByText(wrapper, 'Explain access').click();
    await flush();
    assert.ok($(wrapper, '.acc-error[role="alert"]').textContent.trim());
    assert.equal($(wrapper, '#ex-headline'), null);
  }
});

test('while explaining, the button is disabled and cannot send a second request', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/access/explain': async () => { await gate.promise; return { body: explanation() }; } }));
  await mountPanel();
  await pick('bob');
  await typeContainer('web');
  buttonByText(wrapper, 'Explain access').click();
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Checking').disabled, true);
  $(wrapper, '#ex-container').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  gate.release();
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/access/explain').length, 1);
});
