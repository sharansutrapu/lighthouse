import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { flush } from '../../helpers/mockApi.js';
import { sharedState, showToast } from '../../../src/utils/sharedState.js';
import { confirmDialog } from '../../../src/components/ui/useConfirm.js';
import { resetSession, makeRouter } from './_helpers.js';

globalThis.__lhFeatureModules = {};
const { default: App } = await import('../../../src/App.vue');

const Page = (label) => defineComponent({ render: () => h('div', { class: 'page' }, label) });
const routes = [
  { path: '/dashboard', component: Page('Dashboard page'), meta: { layout: 'main' } },
  { path: '/login', component: Page('Login page'), meta: { layout: 'bare' } },
];

let wrapper = null;
const originalMatchMedia = window.matchMedia;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  window.matchMedia = originalMatchMedia;
  resetSession();
});

async function mountApp(path) {
  const router = makeRouter(routes);
  router.push(path);
  await router.isReady();
  wrapper = mount(App, {
    attachTo: document.body,
    global: { plugins: [router], stubs: { MainLayout: { template: '<div class="layout-stub"><slot /></div>' } } },
  });
  await flush();
  return router;
}

test('routes with meta.layout "main" render inside the main layout; others are bare', async () => {
  const router = await mountApp('/dashboard');
  assert.equal(wrapper.find('.layout-stub').exists(), true);
  assert.equal(wrapper.get('.layout-stub .page').text(), 'Dashboard page');

  await router.push('/login');
  await flush();
  assert.equal(wrapper.find('.layout-stub').exists(), false, 'login is rendered without the sidebar layout');
  assert.equal(wrapper.get('.page').text(), 'Login page');
});

test('the root element mirrors the active theme', async () => {
  sharedState.theme = 'light';
  await mountApp('/login');
  assert.equal(wrapper.get('div').attributes('data-theme'), 'light');
  sharedState.theme = 'dark';
  await flush(1);
  assert.equal(wrapper.get('div').attributes('data-theme'), 'dark');
});

test('toasts and confirmation dialogs are hosted by the app root on every layout', async () => {
  await mountApp('/login');
  showToast('Heads up', 'from anywhere', 'error');
  await flush(1);
  assert.match(wrapper.get('.toast-notification').text(), /Heads up/);

  const pending = confirmDialog({ title: 'Sure?', message: 'Really', confirmText: 'Yes' });
  await flush();
  const yes = [...document.body.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Yes');
  assert.ok(yes);
  yes.click();
  assert.equal(await pending, true);
});

test('the OS theme listener lives exactly as long as the app', async () => {
  const added = [];
  const removed = [];
  window.matchMedia = () => ({
    matches: false,
    addEventListener: (type, fn) => added.push([type, fn]),
    removeEventListener: (type, fn) => removed.push([type, fn]),
  });
  await mountApp('/login');
  assert.equal(added.length, 1);
  assert.equal(added[0][0], 'change');
  assert.equal(removed.length, 0);
  wrapper.unmount();
  wrapper = null;
  assert.equal(removed.length, 1);
  assert.equal(removed[0][1], added[0][1], 'the same handler is detached');
});

test('an OS theme change only applies while the preference is auto', async () => {
  let handler;
  window.matchMedia = () => ({
    matches: true,
    addEventListener: (_t, fn) => (handler = fn),
    removeEventListener() {},
  });
  sharedState.themePreference = 'light';
  sharedState.theme = 'light';
  await mountApp('/login');
  handler();
  assert.equal(sharedState.theme, 'light', 'explicit light preference wins over the OS');
  sharedState.themePreference = 'auto';
  handler();
  assert.equal(sharedState.theme, 'dark');
  sharedState.themePreference = 'auto';
});

test.after(() => {
  delete globalThis.__lhFeatureModules;
});
