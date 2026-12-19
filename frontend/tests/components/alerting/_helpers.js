import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { resetDom } from '../../helpers/dom.js';
import { flush } from '../../helpers/mockApi.js';

export { flush };

// deferred lets a test hold a mocked response open until it calls release(),
// which is deterministic where a timer-based delay would race the test.
export function deferred() {
  let release;
  const promise = new Promise((resolve) => { release = resolve; });
  return { promise, release };
}

export function makeJwt(payload = {}) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ exp: Math.floor(Date.now() / 1000) + 3600, ...payload })}.sig`;
}

export function signIn(user = { id: 1, username: 'alice', is_admin: false }) {
  secureStorage.setItem('token', makeJwt({ id: user.id }));
  sharedState.currentUser = user;
}

export function resetState() {
  sharedState.currentUser = null;
  sharedState.toast.visible = false;
  sharedState.toast.title = '';
  sharedState.toast.message = '';
  resetDom();
}

export async function makeRouter(path = '/', extra = []) {
  const stub = { render: () => null };
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: stub },
      { path: '/login', component: stub },
      { path: '/account', component: stub },
      { path: '/admin/identity', component: stub },
      ...extra,
    ],
  });
  router.push(path);
  await router.isReady();
  return router;
}

export async function mountWithRouter(component, { props = {}, path = '/', routes = [] } = {}) {
  const router = await makeRouter(path, routes);
  const wrapper = mount(component, { props, attachTo: document.body, global: { plugins: [router] } });
  await flush();
  return { wrapper, router };
}

export function setValue(el, value) {
  if (el.type === 'checkbox') {
    el.checked = value;
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return;
  }
  el.value = value;
  el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
}

export const $ = (root, selector) => {
  const el = root.element || root;
  if (!el.querySelector) return null;
  return el.matches && el.matches(selector) ? el : el.querySelector(selector);
};
export const $$ = (root, selector) => {
  const el = root.element || root;
  return el.querySelectorAll ? [...el.querySelectorAll(selector)] : [];
};
export const buttonByText = (root, text) => $$(root, 'button').find((b) => b.textContent.trim() === text) || $$(root, 'button').find((b) => b.textContent.includes(text));

export function submit(form) {
  form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
}

export function installClipboard(impl) {
  const writes = [];
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: impl || (async (text) => { writes.push(text); }) },
  });
  return writes;
}

export function removeClipboard() {
  delete navigator.clipboard;
}
