// Small helpers shared by the component tests of the feature slice. Import
// '../../helpers/dom.js' FIRST in the test file, then this module.
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import { resetDom } from '../../helpers/dom.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { setSessionLostHandler } from '../../../src/utils/authRefresh.js';
import { resolveConfirm } from '../../../src/components/ui/useConfirm.js';

export { flush };

// Toast timers (4 s) and similar long timers must not keep the test process alive.
const realSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = function patchedSetTimeout(fn, ms, ...rest) {
  const timer = realSetTimeout(fn, ms, ...rest);
  if (ms >= 1000 && typeof timer?.unref === 'function') timer.unref();
  return timer;
};

export function makeJwt(payload = {}) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ exp: Math.floor(Date.now() / 1000) + 3600, ...payload })}.sig`;
}

export const ADMIN = { id: 1, username: 'root', is_admin: true };
export const VIEWER = { id: 2, username: 'view', is_admin: false };
export const EDITOR = { id: 3, username: 'ed', is_admin: false, can_edit_deployments: true, can_create_deployments: true, can_start: true };

export function signIn(user = ADMIN) {
  secureStorage.setItem('token', makeJwt({ id: user?.id ?? 1 }));
  sharedState.currentUser = user ? { ...user } : null;
}

export function resetState() {
  sharedState.currentUser = null;
  sharedState.deploymentMode = 'standalone';
  sharedState.envStartPermission = false;
  sharedState.envStopPermission = false;
  sharedState.envRestartPermission = false;
  sharedState.envDeletePermission = false;
  sharedState.toast.visible = false;
  sharedState.toast.title = '';
  sharedState.toast.message = '';
}

export function makeRouter(routes = []) {
  const catchAll = { path: '/:pathMatch(.*)*', component: { template: '<div />' } };
  return createRouter({ history: createMemoryHistory(), routes: [...routes, catchAll] });
}

// harness owns everything a test creates so one afterEach(h.done) cleans it up.
export function harness() {
  const wrappers = [];
  let api = null;
  let lost = 0;
  setSessionLostHandler(() => { lost += 1; });
  return {
    get api() { return api; },
    get sessionLost() { return lost; },
    mockApi(routes) {
      api?.restore();
      api = mockApi(routes);
      return api;
    },
    mount(component, options = {}) {
      const wrapper = mount(component, { attachTo: document.body, ...options });
      wrappers.push(wrapper);
      return wrapper;
    },
    async mountWithRouter(component, options = {}, routes = [], path = '/') {
      const router = makeRouter(routes);
      router.push(path);
      await router.isReady();
      const wrapper = this.mount(component, { ...options, global: { ...(options.global || {}), plugins: [router, ...((options.global && options.global.plugins) || [])] } });
      return { wrapper, router };
    },
    async done() {
      for (const w of wrappers.splice(0)) {
        try { w.unmount(); } catch { /* already unmounted */ }
      }
      api?.restore();
      api = null;
      lost = 0;
      resolveConfirm(false);
      resetDom();
      resetState();
      setSessionLostHandler(() => { lost += 1; });
    },
  };
}

// DOM helpers (modals teleport to <body>, so these look at the whole document).
export const q = (sel, root = document.body) => root.querySelector(sel);
export const qa = (sel, root = document.body) => [...root.querySelectorAll(sel)];
export const bodyText = () => document.body.textContent.replace(/\s+/g, ' ');
export const buttonByText = (re, root = document.body) =>
  qa('button', root).find((b) => (re instanceof RegExp ? re.test(b.textContent) : b.textContent.trim() === re));

export async function click(el) {
  if (!el) throw new Error('click: element not found');
  // Like a real user, a click on a disabled control does nothing.
  if (!el.disabled) el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
  await flush();
}

export async function setValue(el, value) {
  if (!el) throw new Error('setValue: element not found');
  el.value = value;
  el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
  await flush();
}

export async function setChecked(el, checked = true) {
  if (!el) throw new Error('setChecked: element not found');
  el.checked = checked;
  el.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
}

export async function key(el, name, init = {}) {
  el.dispatchEvent(new KeyboardEvent('keydown', { key: name, bubbles: true, cancelable: true, ...init }));
  await flush();
}

// The shared confirmation dialog (components/ui/ConfirmDialog) answers
// confirmDialog() calls; mount it once per test with h.mount(ConfirmDialog).
export const confirmEl = () => q('.ux-confirm-dialog');
export const confirmText = () => (confirmEl() ? confirmEl().textContent.replace(/\s+/g, ' ') : '');
export async function confirmAccept() {
  await click(qa('button', confirmEl()).at(-1));
}
export async function confirmCancel() {
  await click(qa('button', confirmEl())[0]);
}

export async function waitFor(check, { timeout = 3000, label = 'condition' } = {}) {
  const start = Date.now();
  for (;;) {
    let ok = false;
    try { ok = !!check(); } catch { ok = false; }
    if (ok) return;
    if (Date.now() - start > timeout) throw new Error(`waitFor timed out: ${label}`);
    await flush(1);
  }
}

// gate gives a deterministic "slow response": await gate.wait() inside a mock
// handler and call gate.open() when the test wants the response to arrive.
export function gate() {
  let open;
  const promise = new Promise((resolve) => { open = resolve; });
  return { wait: () => promise, open: () => { open(); return flush(); } };
}

// registerRegistryShim is kept for tests that still call it: the shared loader now
// expands src/features/registry.js's import.meta.glob natively, so it does nothing.
export function registerRegistryShim() {}
