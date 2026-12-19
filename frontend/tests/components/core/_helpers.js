import { DOMWrapper } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { resetDom } from '../../helpers/dom.js';

export function makeJwt(payload = {}) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + 3600;
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode({ exp, ...payload })}.sig`;
}

export const admin = { id: 1, username: 'root', is_admin: true, role: 'admin' };
export const regular = { id: 2, username: 'bob', is_admin: false, role: 'user' };

// signIn stores a valid token and sets the current user the way the app does after login.
// `claims` lets a test force a different token string (e.g. { jti: 2 }), which resets
// token-keyed module state such as the shared container list.
export function signIn(user = admin, claims = {}) {
  secureStorage.setItem('token', makeJwt({ id: user.id, is_admin: !!user.is_admin, ...claims }));
  sharedState.currentUser = user;
}

export function resetSession() {
  sharedState.currentUser = null;
  sharedState.toast.visible = false;
  sharedState.toast.title = '';
  sharedState.toast.message = '';
  sharedState.forcePasswordChange = false;
  sharedState.showPasswordModal = false;
  sharedState.deploymentMode = 'standalone';
  sharedState.isBackendDisconnected = false;
  resetDom();
}

export function makeRouter(routes = [{ path: '/', component: { template: '<div />' } }]) {
  return createRouter({ history: createMemoryHistory(), routes });
}

// byText finds an element by (partial) text. The result is a test-utils DOMWrapper
// that also forwards unknown properties (disabled, click, textContent, ...) to the element.
export const byText = (root, selector, text) => {
  const el = [...root.querySelectorAll(selector)].find((e) => e.textContent.replace(/\s+/g, ' ').trim().includes(text));
  return el ? wrap(el) : undefined;
};

export function wrap(el) {
  if (!el) return undefined;
  const wrapper = new DOMWrapper(el);
  return new Proxy(wrapper, {
    get(target, prop) {
      if (prop in target) return Reflect.get(target, prop, target);
      const value = el[prop];
      return typeof value === 'function' ? value.bind(el) : value;
    },
  });
}

export function setValue(el, value, event = 'input') {
  el.value = value;
  el.dispatchEvent(new Event(event, { bubbles: true }));
}

// gate/held make "request still in flight" states deterministic: the route answers
// only after release() (timer-based delays are unreliable with Windows' 15ms timers).
export function gate() {
  let release;
  const promise = new Promise((resolve) => { release = resolve; });
  return { promise, release };
}
export const held = (g, spec) => async () => {
  await g.promise;
  return spec;
};

export function key(el, k, init = {}) {
  el.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...init }));
}

// installRegistry must run before the first import of a component that reaches
// src/features/registry.js. The loader expands its import.meta.glob natively; this
// replaces the result with `modules`, keyed like the glob:
// { './demo/index.js': { default: {...feature} } }.
export function installRegistry(modules = {}) {
  globalThis.__lhFeatureModules = modules;
}
