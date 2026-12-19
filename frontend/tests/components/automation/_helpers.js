// Shared helpers for the automation component tests. The test file must import
// '../../helpers/dom.js' before this module.
import { secureStorage } from '../../../src/utils/storage.js';
import { setSessionLostHandler } from '../../../src/utils/authRefresh.js';
import { sharedState } from '../../../src/utils/sharedState.js';

export function makeJwt(payload = {}) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ exp: Math.floor(Date.now() / 1000) + 3600, id: 1, ...payload })}.sig`;
}

// signIn stores a token and returns a counter of session-lost notifications.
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
  sharedState.deploymentMode = 'standalone';
}

export const $ = (selector, root = document.body) => root.querySelector(selector);
export const $$ = (selector, root = document.body) => [...root.querySelectorAll(selector)];
export const text = (root = document.body) => root.textContent.replace(/\s+/g, ' ').trim();

export function button(label, root = document.body) {
  return $$('button', root).find((b) => b.textContent.trim() === label || b.getAttribute('aria-label') === label);
}

export function setValue(el, value) {
  if (el.type === 'checkbox' || el.type === 'radio') {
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

// settle lets promises, the mocked fetch and Vue's scheduler finish without
// using setTimeout, so it also works while timers are mocked.
export async function settle(rounds = 10) {
  for (let i = 0; i < rounds; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

export function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

export const operations = () => [
  {
    id: 'container.restart',
    title: 'Restart container',
    category: 'Containers',
    description: 'Restarts a container.',
    risk: 'medium',
    can_run: true,
    params: [{ name: 'container', type: 'container', label: 'Container', required: true }],
  },
  {
    id: 'images.prune',
    title: 'Prune images',
    category: 'Images',
    description: 'Removes unused images.',
    risk: 'high',
    can_run: true,
    params: [
      { name: 'older_than_days', type: 'int', label: 'Older than (days)', required: false, help: 'For example 30' },
      { name: 'mode', type: 'enum', enum: ['safe', 'all'], label: 'Mode', required: true },
      { name: 'dry', type: 'bool', label: 'Dry run only', required: false, help: 'Report only.' },
      { name: 'note', type: 'string', label: 'Note', required: false, help: 'Why' },
    ],
  },
  { id: 'stack.redeploy', title: 'Redeploy stack', category: 'Stacks', description: 'Redeploys.', risk: 'high', can_run: false, params: [] },
  { id: 'system.ping', title: 'Ping', category: 'Containers', description: 'Does nothing.', risk: 'low', can_run: true, params: [] },
];

export const triggers = () => [
  { type: 'unhealthy_for', title: 'Unhealthy for a while', description: 'A container stays unhealthy.', available: true, target: 'container', defaults: { minutes: 3 } },
  { type: 'restart_loop', title: 'Restart loop', description: 'A container keeps dying.', available: true, target: 'container', defaults: { deaths: 3, window_minutes: 10 } },
  { type: 'disk_high', title: 'Disk almost full', description: 'The host disk fills up.', available: true, target: 'system', defaults: { percent: 85 } },
  { type: 'node_offline', title: 'Node offline', description: 'A node is gone.', available: false, target: 'node', defaults: { minutes: 2 } },
];
