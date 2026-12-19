// Shared helpers for the container-editor component tests. The test file must
// import '../../helpers/dom.js' before this module.
import { reactive, computed } from 'vue';
import { mount } from '@vue/test-utils';
import { secureStorage } from '../../../src/utils/storage.js';
import { setSessionLostHandler } from '../../../src/utils/authRefresh.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { EDITOR_KEY } from '../../../src/features/container-editor/editorContext.js';
import { formFromSpec } from '../../../src/features/container-editor/editorForm.js';
import { validateForm } from '../../../src/features/container-editor/editorValidate.js';
import { richSpec } from '../../editor-fixtures.js';

export { richSpec };

export function makeJwt(payload = {}) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ exp: Math.floor(Date.now() / 1000) + 3600, id: 1, ...payload })}.sig`;
}

// signIn stores a token and returns a spy that records session-lost notifications.
export function signIn(payload) {
  secureStorage.setItem('token', makeJwt(payload));
  const lost = { count: 0 };
  setSessionLostHandler(() => { lost.count += 1; });
  return lost;
}

export function signOut() {
  secureStorage.removeItem('token');
  setSessionLostHandler(() => {});
  sharedState.currentUser = null;
  sharedState.toast.visible = false;
}

// The shared toast timer keeps the process alive for 4s; unref it.
const realSetTimeout = globalThis.setTimeout;
export function unrefLongTimers() {
  globalThis.setTimeout = (fn, ms, ...rest) => {
    const handle = realSetTimeout(fn, ms, ...rest);
    if (ms === 4000 && handle?.unref) handle.unref();
    return handle;
  };
  return () => { globalThis.setTimeout = realSetTimeout; };
}

export const $ = (selector, root = document.body) => root.querySelector(selector);
export const $$ = (selector, root = document.body) => [...root.querySelectorAll(selector)];
export const text = (root = document.body) => root.textContent.replace(/\s+/g, ' ').trim();

export function button(label, root = document.body) {
  return $$('button', root).find((b) => b.textContent.trim() === label || b.getAttribute('aria-label') === label);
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

export function press(el, key, init = {}) {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  el.dispatchEvent(event);
  return event;
}

// byLabel finds a form control through its <label for=...>.
export function byLabel(label, root = document.body) {
  const l = $$('label', root).find((x) => x.textContent.replace(/\s*\*\s*$/, '').trim() === label);
  return l ? root.querySelector(`[id="${l.getAttribute('for')}"]`) : null;
}

// mountSection mounts an editor form section inside a context like the page's.
export function mountSection(component, { spec = richSpec(), canDanger = true, readOnly = false, baseline = spec } = {}) {
  const form = reactive(formFromSpec(spec));
  const ctx = reactive({
    form,
    errors: computed(() => validateForm(form)),
    readOnly,
    canDanger,
    baseline,
  });
  const wrapper = mount(component, { attachTo: document.body, global: { provide: { [EDITOR_KEY]: ctx } } });
  return { wrapper, form, ctx };
}

// gate makes "request still in flight" deterministic: a route handler awaits
// gate.promise and the test calls gate.release() when the answer may arrive
// (timer-based delays are unreliable with Windows' coarse timers).
export function gate() {
  let release;
  const promise = new Promise((resolve) => { release = resolve; });
  return { promise, release };
}

// waitFor polls until check() is truthy instead of assuming a fixed number of ticks.
export async function waitFor(check, { timeout = 5000, label = 'condition' } = {}) {
  const start = Date.now();
  for (;;) {
    let ok = false;
    try { ok = !!check(); } catch { ok = false; }
    if (ok) return;
    if (Date.now() - start > timeout) throw new Error(`waitFor timed out: ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}
