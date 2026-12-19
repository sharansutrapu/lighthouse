import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import AccessView from '../../../src/features/access/AccessView.vue';
import { $, flush, mountWithRouter, resetState, setValue, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const routes = () => ({
  'GET /api/admin/access/users': { body: { users: [] } },
  'GET /api/admin/access/containers': { body: { containers: [] } },
  'GET /api/admin/teams': { body: [] },
});

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(AccessView, { path: '/admin/access' });
  wrapper = mounted.wrapper;
}

const tab = (id) => $(wrapper, `#access-tab-${id}`);
const panel = (id) => $(wrapper, `#access-panel-${id}`);
const simulatorRequests = () => api.callsTo('GET', '/api/admin/access/users').filter((c) => c.query.limit === '100');

test('opens on the explain tab with the simulator not yet built', async () => {
  api = mockApi(routes());
  await mountView();
  assert.equal($(wrapper, 'h1').textContent, 'Access');
  assert.equal(tab('explain').getAttribute('aria-selected'), 'true');
  assert.equal(tab('simulate').getAttribute('aria-selected'), 'false');
  assert.equal(panel('explain').hidden, false);
  assert.equal(panel('simulate').hidden, true);
  assert.ok($(panel('explain'), '#ex-user-search'));
  assert.equal($(panel('simulate'), '#sim-text'), null);
  assert.equal(simulatorRequests().length, 0, 'the simulator loads its data only when first opened');
});

test('tabs have the roving tabindex and link to their panels', async () => {
  api = mockApi(routes());
  await mountView();
  assert.equal(tab('explain').tabIndex, 0);
  assert.equal(tab('simulate').tabIndex, -1);
  assert.equal(tab('simulate').getAttribute('aria-controls'), 'access-panel-simulate');
  assert.equal(panel('simulate').getAttribute('aria-labelledby'), 'access-tab-simulate');
});

test('clicking a tab shows its panel, builds it once and keeps the other panel\'s state', async () => {
  api = mockApi(routes());
  await mountView();
  setValue($(wrapper, '#ex-container'), 'web-1');
  tab('simulate').click();
  await flush();
  assert.equal(panel('simulate').hidden, false);
  assert.equal(panel('explain').hidden, true);
  assert.ok($(panel('simulate'), '#sim-text'));
  assert.equal(simulatorRequests().length, 1);

  tab('explain').click();
  await flush();
  assert.equal($(wrapper, '#ex-container').value, 'web-1', 'typed input survives switching tabs');
  tab('simulate').click();
  await flush();
  assert.equal(simulatorRequests().length, 1, 'not rebuilt on the second visit');
});

test('arrow keys move between tabs, wrap around, move focus and ignore other keys', async () => {
  api = mockApi(routes());
  await mountView();
  const list = $(wrapper, '[role="tablist"]');
  const press = (key) => {
    const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
    list.dispatchEvent(event);
    return event;
  };
  assert.equal(press('ArrowRight').defaultPrevented, true);
  await flush();
  assert.equal(tab('simulate').getAttribute('aria-selected'), 'true');
  assert.equal(document.activeElement, tab('simulate'));
  press('ArrowRight');
  await flush();
  assert.equal(tab('explain').getAttribute('aria-selected'), 'true', 'wraps to the first tab');
  press('ArrowLeft');
  await flush();
  assert.equal(tab('simulate').getAttribute('aria-selected'), 'true', 'wraps to the last tab');
  assert.equal(press('Home').defaultPrevented, false);
  assert.equal(press('Tab').defaultPrevented, false);
  assert.equal(tab('simulate').getAttribute('aria-selected'), 'true');
});
