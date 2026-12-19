// Shared helpers for the crashes component tests. The test file must import
// '../../helpers/dom.js' before this module.
import { secureStorage } from '../../../src/utils/storage.js';
import { setSessionLostHandler } from '../../../src/utils/authRefresh.js';
import { sharedState } from '../../../src/utils/sharedState.js';

export function makeJwt(payload = {}) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ exp: Math.floor(Date.now() / 1000) + 3600, id: 1, ...payload })}.sig`;
}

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
  sharedState.envRestartPermission = false;
  sharedState.toast.visible = false;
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
  el.dispatchEvent(new Event('input', { bubbles: true }));
}

// settle lets promises, the mocked fetch and Vue's scheduler finish without
// setTimeout, so it also works while timers are mocked.
export async function settle(rounds = 10) {
  for (let i = 0; i < rounds; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

export function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

const ago = (ms) => new Date(Date.now() - ms).toISOString();

export const crash = (id, over = {}) => ({
  id,
  container_name: 'web',
  container_id: `cid-${id}`,
  image: 'nginx:1.27',
  reason: 'exit_nonzero',
  exit_code: 1,
  signal: '',
  loop_count: 1,
  title: `web exited with code 1 (#${id})`,
  uptime_seconds: 125,
  created_at: ago(id * 5 * 60_000),
  changed_since_last_run: false,
  ...over,
});
