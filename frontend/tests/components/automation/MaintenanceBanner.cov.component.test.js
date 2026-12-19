import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import MaintenanceBanner from '../../../src/features/automation/MaintenanceBanner.vue';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $$, signIn, signOut, settle, text } from './_helpers.js';

const Blank = { render: () => null };
let api;
let wrapper;

async function setup(body) {
  signIn();
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] });
  api = mockApi({ 'GET /api/maintenance-windows/active': { body } });
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/:p(.*)*', component: Blank }] });
  router.push('/');
  await router.isReady();
  wrapper = mount(MaintenanceBanner, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('a repeating window without a time zone is shown in UTC', async () => {
  await setup([{ id: 1, name: 'Nightly', recurring: true, active_until: '2030-01-02T03:00:00Z' }]);
  assert.match(text(), /until .*03:00|until .*3:00/);
});

test('a window with no end, no effects and no banner shows only its name', async () => {
  await setup([{ id: 1, name: 'Open ended', recurring: false }]);
  const row = $$('.mw-row')[0].textContent.replace(/\s+/g, ' ');
  assert.match(row, /Maintenance in progress: Open ended/);
  assert.doesNotMatch(row, /until|·|—/);
});
