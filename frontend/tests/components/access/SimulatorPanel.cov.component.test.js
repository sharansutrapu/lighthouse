import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import SimulatorPanel from '../../../src/features/access/SimulatorPanel.vue';
import { $, $$, buttonByText, flush, resetState, setValue, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const item = (name, over = {}) => ({ name, node_id: '', is_remote: false, ...over });
const result = (over = {}) => ({
  matched: [item('web'), item('db-1')],
  matched_count: 2,
  unmatched: [],
  unmatched_count: 0,
  hidden: [],
  hidden_count: 0,
  patterns: [],
  errors: [],
  warnings: [],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/admin/access/users': { body: { users: [{ id: 2, username: 'bob', team_id: 10, allowed_containers: 'web', is_restricted_access: true }, { id: 3, username: 'eve' }] } },
    'GET /api/admin/teams': { body: [{ id: 10, name: 'Ops' }] },
    'POST /api/admin/access/simulate': { body: result() },
    ...over,
  };
}

async function mountPanel() {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(SimulatorPanel, { attachTo: document.body });
  await flush();
}
const sims = () => api.callsTo('POST', '/api/admin/access/simulate');
const simulate = async () => {
  buttonByText(wrapper, 'Simulate').click();
  await flush();
};
const pickUser = async (value) => {
  const select = $(wrapper, '#sim-user');
  select.value = value;
  select.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
};

test('an answer with no lists at all is shown as an empty result', async () => {
  api = mockApi(routes({ 'POST /api/admin/access/simulate': { body: {} } }));
  await mountPanel();
  setValue($(wrapper, '#sim-text'), 'web');
  await flush();
  await simulate();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.match(wrapper.text(), /None/);
  assert.match(wrapper.text(), /Nothing suspicious found/);
});

test('null account and team lists leave the pickers empty', async () => {
  api = mockApi(routes({ 'GET /api/admin/access/users': { text: 'null' }, 'GET /api/admin/teams': { text: 'null' } }));
  await mountPanel();
  assert.equal($$(wrapper, '#sim-user option').length, 1);
});

test('an account without patterns, team or restriction loads as an unrestricted blank baseline', async () => {
  api = mockApi(routes());
  await mountPanel();
  await pickUser('3');
  assert.equal($(wrapper, '#sim-text').value, '');
  assert.equal(sims().length, 1);
  assert.equal(sims()[0].json.is_restricted_access, false);
});

test('choosing an account id that is not in the list simulates nothing', async () => {
  api = mockApi(routes());
  await mountPanel();
  await pickUser('999');
  assert.equal(sims().length, 0);
  assert.equal(buttonByText(wrapper, 'Simulate').disabled, false);
});

test('the comparison names remote containers, says "None" for an empty side, and flags truncated lists', async () => {
  let call = 0;
  api = mockApi(routes({
    'POST /api/admin/access/simulate': () => {
      call += 1;
      if (call === 1) return { body: result({ matched: [item('web'), item('old', { is_remote: true, node_id: 'edge-1' })], matched_count: 2 }) };
      return { body: result({ matched: [item('web'), item('new', { is_remote: true, node_id: 'edge-2' })], matched_count: 40 }) };
    },
  }));
  await mountPanel();
  await pickUser('2');
  setValue($(wrapper, '#sim-text'), 'web, new');
  await flush();
  await simulate();
  const text = wrapper.text();
  assert.match(text, /new\s*·\s*edge-2/);
  assert.match(text, /old\s*·\s*edge-1/);
  assert.match(text, /only the containers listed below/);
});

test('a comparison with only gained containers shows None under lost', async () => {
  let call = 0;
  api = mockApi(routes({
    'POST /api/admin/access/simulate': () => {
      call += 1;
      return { body: result({ matched: call === 1 ? [item('web')] : [item('web'), item('extra')], matched_count: call === 1 ? 1 : 2 }) };
    },
  }));
  await mountPanel();
  await pickUser('2');
  setValue($(wrapper, '#sim-text'), 'web, extra');
  await flush();
  await simulate();
  const columns = $$(wrapper, '.acc-columns li').map((li) => li.textContent.trim());
  assert.ok(columns.includes('extra'));
  assert.ok(columns.includes('None'));
});

test('a result with errors but no warnings does not claim that nothing is suspicious', async () => {
  api = mockApi(routes({ 'POST /api/admin/access/simulate': { body: result({ errors: [{ pattern: '(', message: 'missing closing )' }] }) } }));
  await mountPanel();
  setValue($(wrapper, '#sim-text'), '(');
  await flush();
  await simulate();
  assert.match(wrapper.text(), /missing closing \)/);
  assert.doesNotMatch(wrapper.text(), /Nothing suspicious found/);
});

test('a comparison with only lost containers shows None under gained', async () => {
  let call = 0;
  api = mockApi(routes({
    'POST /api/admin/access/simulate': () => {
      call += 1;
      return { body: result({ matched: call === 1 ? [item('web'), item('gone')] : [item('web')], matched_count: call === 1 ? 2 : 1 }) };
    },
  }));
  await mountPanel();
  await pickUser('2');
  setValue($(wrapper, '#sim-text'), 'web');
  await flush();
  await simulate();
  const columns = $$(wrapper, '.acc-columns li').map((li) => li.textContent.trim());
  assert.ok(columns.includes('gone'));
  assert.ok(columns.includes('None'));
});

test('result lists name remote containers, platform containers and the pattern that matched', async () => {
  api = mockApi(routes({
    'POST /api/admin/access/simulate': {
      body: result({
        matched: [item('web', { matched_pattern: 'we*' }), item('core', { is_platform: true }), item('far', { is_remote: true, node_id: 'edge-9' })],
        matched_count: 3,
        unmatched: [item('other', { is_remote: true, node_id: 'edge-3' })],
        unmatched_count: 1,
      }),
    },
  }));
  await mountPanel();
  setValue($(wrapper, '#sim-text'), 'we*');
  await flush();
  await simulate();
  const text = wrapper.text();
  assert.match(text, /platform/);
  assert.match(text, /we\*/);
  assert.match(text, /far\s*·\s*edge-9/);
  assert.match(text, /other\s*·\s*edge-3/);
});
