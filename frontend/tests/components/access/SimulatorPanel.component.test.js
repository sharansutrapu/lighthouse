import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import SimulatorPanel from '../../../src/features/access/SimulatorPanel.vue';
import { $, $$, buttonByText, deferred, flush, resetState, setValue, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const users = () => [
  { id: 2, username: 'bob', team: 'Ops', team_id: 10, allowed_containers: 'web, db-*', is_restricted_access: true },
  { id: 3, username: 'eve', allowed_containers: '', is_restricted_access: false },
];
const teams = () => [{ id: 10, name: 'Ops' }, { id: 11, name: 'Dev' }];
const names = (...list) => list.map((name) => ({ name, node_id: '', is_remote: false }));
const result = (over = {}) => ({
  unrestricted: false,
  matched: names('web', 'db-1'),
  matched_count: 2,
  unmatched: names('cache'),
  unmatched_count: 1,
  hidden: [],
  hidden_count: 0,
  patterns: [{ raw: 'web', source: 'user', regex: '^web$', valid: true, match_count: 1 }],
  errors: [],
  warnings: [],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/admin/access/users': { body: { users: users() } },
    'GET /api/admin/teams': { body: teams() },
    'POST /api/admin/access/simulate': { body: result() },
    ...over,
  };
}

async function mountPanel() {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(SimulatorPanel, { attachTo: document.body });
  await flush();
}

const text = () => wrapper.element.querySelector('#sim-text');
const simulate = async () => {
  buttonByText(wrapper, 'Simulate').click();
  await flush();
};
const sims = () => api.callsTo('POST', '/api/admin/access/simulate');

test('loads accounts and teams for the pickers', async () => {
  api = mockApi(routes());
  await mountPanel();
  assert.equal(api.callsTo('GET', '/api/admin/access/users')[0].query.limit, '100');
  assert.deepEqual($$(wrapper, '#sim-user option').map((o) => o.textContent), ['None: start from scratch', 'bob (team Ops)', 'eve']);
  assert.deepEqual($$(wrapper, '#sim-team option').map((o) => o.textContent), ['No team', 'Ops', 'Dev']);
  assert.equal($(wrapper, '#sim-team').value, '');
  assert.equal($(wrapper, 'input[type="checkbox"]').checked, true, 'restricted by default');
});

test('picker lists that fail to load leave the form usable', async () => {
  api = mockApi(routes({ 'GET /api/admin/access/users': { status: 403, body: { error: 'x' } }, 'GET /api/admin/teams': { networkError: true } }));
  await mountPanel();
  assert.equal($$(wrapper, '#sim-user option').length, 1);
  assert.equal(buttonByText(wrapper, 'Simulate').disabled, false);
});

test('Simulate sends the pattern text, the restricted flag and the team, then summarises what would be visible', async () => {
  api = mockApi(routes());
  await mountPanel();
  setValue(text(), 'web, db-*');
  setValue($(wrapper, '#sim-team'), '11');
  await flush();
  await simulate();
  assert.deepEqual(sims()[0].json, { allowed_containers: 'web, db-*', is_restricted_access: true, team_id: 11 });
  assert.equal($(wrapper, '#sim-summary').textContent, '2 of 3 containers would be visible');
  assert.deepEqual($$(wrapper, '.acc-names')[0].textContent.replace(/\s+/g, ' ').trim(), 'web db-1');
  assert.match(wrapper.text(), /Visible \(2\)/);
  assert.match(wrapper.text(), /Not visible \(1\)/);
  assert.match(wrapper.text(), /Nothing suspicious found/);
  assert.match(wrapper.text(), /1 container/);
});

test('without a team the team is left out; unchecking restricted access is sent', async () => {
  api = mockApi(routes());
  await mountPanel();
  setValue($(wrapper, 'input[type="checkbox"]'), false);
  await simulate();
  assert.deepEqual(sims()[0].json, { allowed_containers: '', is_restricted_access: false });
});

test('the live pattern count and the length limits are shown; an oversized list cannot be simulated', async () => {
  api = mockApi(routes());
  await mountPanel();
  setValue(text(), 'a, b,, c');
  await flush();
  assert.match(wrapper.text(), /3 patterns/);
  setValue(text(), 'solo');
  await flush();
  assert.match(wrapper.text(), /1 pattern\b/);

  setValue(text(), Array.from({ length: 101 }, (_, i) => `p${i}`).join(','));
  await flush();
  assert.match($(wrapper, '#sim-text-error').textContent, /At most 100 patterns/);
  assert.equal(text().getAttribute('aria-invalid'), 'true');
  assert.equal(buttonByText(wrapper, 'Simulate').disabled, true);

  setValue(text(), 'x'.repeat(8193));
  await flush();
  assert.match($(wrapper, '#sim-text-error').textContent, /at most 8192 characters/);
  await simulate();
  assert.equal(sims().length, 0);

  setValue(text(), 'ok');
  await flush();
  assert.equal(buttonByText(wrapper, 'Simulate').disabled, false);
  assert.equal(text().getAttribute('aria-invalid'), 'false');
});

test('Ctrl+Enter and Cmd+Enter run the simulation from the text box', async () => {
  api = mockApi(routes());
  await mountPanel();
  text().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', ctrlKey: true, bubbles: true, cancelable: true }));
  await flush();
  assert.equal(sims().length, 1);
  text().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', metaKey: true, bubbles: true, cancelable: true }));
  await flush();
  assert.equal(sims().length, 2);
  text().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(sims().length, 2, 'a plain Enter is just a newline');
});

test('a running simulation disables the buttons and ignores Ctrl+Enter', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/admin/access/simulate': async () => { await gate.promise; return { body: result() }; } }));
  await mountPanel();
  buttonByText(wrapper, 'Simulate').click();
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Simulating').disabled, true);
  assert.equal(buttonByText(wrapper, 'Reset').disabled, true);
  assert.equal($(wrapper, '#sim-user').disabled, true);
  text().dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', ctrlKey: true, bubbles: true, cancelable: true }));
  gate.release();
  await flush();
  assert.equal(sims().length, 1);
});

test('errors (400, 403, network) are shown and an earlier result stays until a new one arrives', async () => {
  let reply = { body: result() };
  api = mockApi(routes({ 'POST /api/admin/access/simulate': () => reply }));
  await mountPanel();
  await simulate();
  assert.ok($(wrapper, '#sim-summary'));
  for (const bad of [{ status: 400, body: { error: 'Too many patterns' } }, { status: 403, body: { error: 'Administrator access required' } }, { networkError: true }]) {
    reply = bad;
    await simulate();
    assert.ok($(wrapper, '.acc-error[role="alert"]').textContent.trim());
    assert.equal(buttonByText(wrapper, 'Simulate').disabled, false);
  }
  reply = { body: result({ matched: [], matched_count: 0, unmatched_count: 3 }) };
  await simulate();
  assert.equal($(wrapper, '.acc-error[role="alert"]'), null, 'the error clears on the next attempt');
});

test('server findings: ignored patterns, warnings with examples, partial and truncated inventory', async () => {
  api = mockApi(routes({
    'POST /api/admin/access/simulate': {
      body: result({
        errors: [{ pattern: '(', message: 'missing closing )' }],
        warnings: [{ severity: 'warn', message: 'Pattern * matches everything', examples: ['web', 'db'] }, { severity: 'info', message: 'Plain names match exactly' }],
        partial: true,
        unavailable_nodes: ['edge-1'],
        truncated: true,
        inventory_problem: 'Docker is unreachable',
        patterns: [{ raw: '(', source: 'user', valid: false }, { raw: 'web', source: 'team', regex: '^web$', valid: true, match_count: 3 }],
      }),
    },
  }));
  await mountPanel();
  await simulate();
  assert.equal($(wrapper, '.acc-findings[role="alert"]').textContent.replace(/\s+/g, ' ').trim(), 'Ignored(: missing closing )');
  const warnings = $$(wrapper, '.acc-findings')[1];
  assert.ok($(warnings, '.badge-warning'));
  assert.match(warnings.textContent, /Pattern \* matches everything/);
  assert.match(warnings.textContent, /For example: web, db\./);
  assert.match(warnings.textContent, /Note/);
  assert.match(wrapper.text(), /Docker is unreachable/);
  assert.match(wrapper.text(), /Containers on edge-1 could not be listed/);
  assert.match(wrapper.text(), /Only part of the container list was checked/);
  assert.doesNotMatch(wrapper.text(), /Nothing suspicious/);
  const rows = $$(wrapper, '.acc-table tbody tr');
  assert.match(rows[0].textContent, /ignored/);
  assert.match(rows[1].textContent, /3 containers/);
});

test('hidden (excluded) containers and long lists are explained', async () => {
  api = mockApi(routes({
    'POST /api/admin/access/simulate': {
      body: result({ matched_count: 5, hidden_count: 1, hidden: names('secret'), matched: [{ name: 'web', node_id: 'edge-1', is_remote: true, is_platform: true, matched_pattern: 'web' }], unmatched_count: 4, unmatched: [] }),
    },
  }));
  await mountPanel();
  await simulate();
  assert.match($(wrapper, '#sim-summary').textContent, /1 matching container is hidden by EXCLUDE_CONTAINERS/);
  assert.match(wrapper.text(), /Matched but hidden \(1\)/);
  assert.match(wrapper.text(), /\u2026and 4 more/);
  assert.match(wrapper.text(), /web\s*\u00b7 edge-1/);
  assert.match(wrapper.text(), /platform/);
  assert.match(wrapper.text(), /\u2190 web/);
});

test('an unrestricted account is said to see everything', async () => {
  api = mockApi(routes({ 'POST /api/admin/access/simulate': { body: result({ unrestricted: true }) } }));
  await mountPanel();
  await simulate();
  assert.match($(wrapper, '#sim-summary').textContent, /would see every container/);
});

test('starting from an account fills the form, simulates it as a baseline and later runs show the difference', async () => {
  let call = 0;
  api = mockApi(routes({
    'POST /api/admin/access/simulate': () => {
      call += 1;
      return { body: call === 1 ? result({ matched: names('web', 'db-1'), matched_count: 2 }) : result({ matched: names('web', 'cache'), matched_count: 2, unmatched: names('db-1') }) };
    },
  }));
  await mountPanel();
  setValue($(wrapper, '#sim-user'), '2');
  await flush();
  assert.equal(text().value, 'web, db-*');
  assert.equal($(wrapper, '#sim-team').value, '10');
  assert.deepEqual(sims()[0].json, { allowed_containers: 'web, db-*', is_restricted_access: true, team_id: 10 });
  assert.match(wrapper.text(), /No container would be gained or lost/);

  setValue(text(), 'web, cache');
  await flush();
  await simulate();
  assert.match(wrapper.text(), /Would gain access \(1\)/);
  assert.match(wrapper.text(), /Would lose access \(1\)/);
  assert.match($$(wrapper, '.acc-columns')[0].textContent, /cache/);
  assert.match($$(wrapper, '.acc-columns')[0].textContent, /db-1/);
});

test('choosing "None" or a different account drops the old baseline', async () => {
  api = mockApi(routes());
  await mountPanel();
  setValue($(wrapper, '#sim-user'), '2');
  await flush();
  setValue($(wrapper, '#sim-user'), '');
  await flush();
  await simulate();
  assert.doesNotMatch(wrapper.text(), /Compared with the account's current patterns/);
});

test('a failed baseline simulation shows the error and leaves no comparison', async () => {
  api = mockApi(routes({ 'POST /api/admin/access/simulate': { status: 500, body: { error: 'simulation failed' } } }));
  await mountPanel();
  setValue($(wrapper, '#sim-user'), '2');
  await flush();
  assert.equal($(wrapper, '.acc-error[role="alert"]').textContent.trim(), 'simulation failed');
  assert.equal($(wrapper, '#sim-summary'), null);
  assert.equal(buttonByText(wrapper, 'Simulate').disabled, false);
});

test('Reset clears the form, result and baseline', async () => {
  api = mockApi(routes());
  await mountPanel();
  setValue($(wrapper, '#sim-user'), '2');
  await flush();
  assert.ok($(wrapper, '#sim-summary'));
  buttonByText(wrapper, 'Reset').click();
  await flush();
  assert.equal(text().value, '');
  assert.equal($(wrapper, '#sim-user').value, '');
  assert.equal($(wrapper, '#sim-team').value, '');
  assert.equal($(wrapper, 'input[type="checkbox"]').checked, true);
  assert.equal($(wrapper, '#sim-summary'), null);
});

test('the pattern table names the team when the pattern came from it', async () => {
  api = mockApi(routes({ 'POST /api/admin/access/simulate': { body: result({ patterns: [{ raw: 'web', source: 'team', regex: '^web$', valid: true, match_count: 1 }, { raw: '', source: 'default', valid: true, regex: '^$', match_count: 0 }] }) } }));
  await mountPanel();
  setValue($(wrapper, '#sim-team'), '11');
  await flush();
  await simulate();
  const rows = $$(wrapper, '.acc-table tbody tr');
  assert.match(rows[0].textContent, /team Dev/);
  assert.match(rows[1].textContent, /\(none\)/);
  assert.match(rows[1].textContent, /default/);
});
