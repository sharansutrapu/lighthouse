import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import IncidentsView from '../../../src/features/alerting/IncidentsView.vue';
import { $, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

test('renders the incidents page: heading, explanation and the incidents panel loading its list', async () => {
  api = mockApi({
    'GET /api/alerts/incidents': { body: [{ id: 1, title: 'web down', status: 'open', container_name: 'web', alert_count: 1, first_at: new Date().toISOString(), last_at: new Date().toISOString() }] },
  });
  signIn({ id: 1, username: 'alice', is_admin: false });
  const mounted = await mountWithRouter(IncidentsView, { path: '/alerts/incidents' });
  wrapper = mounted.wrapper;
  assert.equal($(wrapper, 'h1').textContent, 'Incidents');
  assert.match(wrapper.text(), /You see the containers your account may see/);
  assert.equal(api.callsTo('GET', '/api/alerts/incidents').length, 1);
  assert.match($(wrapper, 'section[aria-label="Alert incidents"]').textContent, /web down/);
});

test('a user without access sees the server\'s refusal inside the page, not a blank screen', async () => {
  api = mockApi({ 'GET /api/alerts/incidents': { status: 403, body: { error: 'System Health permission required' } } });
  signIn({ id: 2, username: 'bob', is_admin: false });
  const mounted = await mountWithRouter(IncidentsView, { path: '/alerts/incidents' });
  wrapper = mounted.wrapper;
  await flush();
  assert.equal($(wrapper, 'h1').textContent, 'Incidents');
  assert.match($(wrapper, '[role="alert"]').textContent, /System Health permission required/);
});
