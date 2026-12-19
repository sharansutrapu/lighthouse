import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import MaintenanceBanner from '../../../src/features/automation/MaintenanceBanner.vue';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, signIn, signOut, settle, text } from './_helpers.js';

const Blank = { render: () => null };
let api;
let wrapper;

const recurring = () => ({
  id: 1, name: 'DB upgrade', recurring: true, timezone: 'UTC', active_until: '2030-01-02T03:00:00Z',
  suppress_alerts: true, hold_automation: true, hold_updates: false, banner: 'Back by 04:00',
});
const oneOff = () => ({ id: 2, name: 'Rack move', recurring: false, active_until: '2030-03-04T10:00:00Z', hold_updates: true });

async function setup(route = { body: [recurring(), oneOff()] }) {
  signIn();
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] });
  api = mockApi({ 'GET /api/maintenance-windows/active': route });
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/:p(.*)*', component: Blank }] });
  router.push('/');
  await router.isReady();
  wrapper = mount(MaintenanceBanner, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}
const rows = () => $$('.mw-row');
const loads = () => api.callsTo('GET', '/api/maintenance-windows/active').length;

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  signOut();
  resetDom();
});

test('MaintenanceBanner shows each window in force with its end, effects and banner text', async () => {
  await setup();
  assert.equal(rows().length, 2);
  const first = text(rows()[0]);
  assert.match(first, /Maintenance in progress: DB upgrade/);
  assert.match(first, /until Wed 2 Jan, 03:00 UTC/);
  assert.match(first, /Alerts muted, Automation on hold/);
  assert.match(first, /— Back by 04:00/);
  assert.doesNotMatch(first, /Updates on hold/);
  assert.match(text(rows()[1]), /Maintenance in progress: Rack move.*until .*\d\d:\d\d.*Updates on hold/);
  assert.doesNotMatch(text(rows()[1]), /—/);
  assert.equal($('.mw-banner').getAttribute('role'), 'status');
  assert.equal($('.mw-link').getAttribute('href'), '/automation?tab=maintenance');
  assert.equal(api.calls[0].headers.authorization.startsWith('Bearer '), true);
});

test('MaintenanceBanner renders nothing when no window is in force', async () => {
  await setup({ body: [] });
  assert.equal($('.mw-banner'), null);
});

test('MaintenanceBanner stays silent when the request fails or the reply is not a list', async () => {
  for (const route of [{ status: 401, body: { error: 'expired' } }, { status: 403, body: { error: 'no' } }, { status: 500, body: {} }, { networkError: true }, { body: { oops: true } }]) {
    await setup(route);
    assert.equal($('.mw-banner'), null);
    assert.equal($('[role="alert"]'), null, 'a failed banner request never nags the user');
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  wrapper = null;
});

test('MaintenanceBanner hides a dismissed notice, accessibly named, and keeps it hidden after the next poll', async () => {
  await setup();
  const hide = $('button[aria-label="Hide the notice about DB upgrade"]');
  assert.equal(hide.textContent.trim(), 'Hide');
  hide.click();
  await settle();
  assert.equal(rows().length, 1);
  assert.match(text(rows()[0]), /Rack move/);

  mock.timers.tick(60000);
  await settle();
  assert.equal(loads(), 2);
  assert.equal(rows().length, 1, 'the dismissed window stays hidden');

  $('button[aria-label="Hide the notice about Rack move"]').click();
  await settle();
  assert.equal($('.mw-banner'), null);
});

test('MaintenanceBanner refreshes every minute, skips refreshes while the tab is hidden, and follows changes', async () => {
  let reply = [recurring()];
  await setup({ body: reply });
  api.restore();
  api = mockApi({ 'GET /api/maintenance-windows/active': () => ({ body: reply }) });

  mock.timers.tick(59999);
  assert.equal(api.calls.length, 0);
  mock.timers.tick(1);
  await settle();
  assert.equal(api.calls.length, 1);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  mock.timers.tick(60000);
  await settle();
  assert.equal(api.calls.length, 1, 'no request while the page is hidden');

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  reply = [];
  mock.timers.tick(60000);
  await settle();
  assert.equal(api.calls.length, 2);
  assert.equal($('.mw-banner'), null, 'the notice disappears when the window ends');
});

test('MaintenanceBanner stops polling when unmounted', async () => {
  await setup();
  wrapper.unmount();
  wrapper = null;
  const before = loads();
  mock.timers.tick(180000);
  await settle();
  assert.equal(loads(), before);
});
