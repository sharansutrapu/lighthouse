import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { setSessionLostHandler } from '../../../src/utils/authRefresh.js';
import { apiStatus } from '../../../src/utils/apiFetch.js';
import { flush, mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';

// Long timers (the 4s toast, delayed URL revocation) are unref'd so finished test files exit promptly.
const nativeSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = function patchedSetTimeout(fn, ms, ...args) {
  const timer = nativeSetTimeout(fn, ms, ...args);
  if (ms >= 4000 && typeof timer?.unref === 'function') timer.unref();
  return timer;
};

export function makeJwt(payload = {}) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const claims = { sid: 'test-session', exp: Math.floor(Date.now() / 1000) + 3600, ...payload };
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode(claims)}.sig`;
}

export const ADMIN = { id: 1, username: 'root', is_admin: true };
export const VIEWER = { id: 2, username: 'viewer', is_admin: false };

const sharedDefaults = {
  currentUser: null,
  forcePasswordChange: false,
  showPasswordModal: false,
  configLoaded: false,
  deploymentMode: 'standalone',
  localNodeId: '',
  envStartPermission: false,
  envStopPermission: false,
  envRestartPermission: false,
  envDeletePermission: false,
  envShellPermission: false,
  isBackendDisconnected: false,
};

// signIn stores a (fake) session token and sets sharedState.currentUser.
let tokenCounter = 0;
export function signIn(user = ADMIN, claims = {}) {
  secureStorage.setItem('token', makeJwt({ is_admin: !!user.is_admin, jti: ++tokenCounter, ...claims }));
  sharedState.currentUser = { ...user };
}

// resetSession restores the shared singletons to a signed-out baseline.
export function resetSession() {
  Object.assign(sharedState, sharedDefaults);
  sharedState.toast.visible = false;
  sharedState.toast.message = '';
  sharedState.toast.title = '';
  for (const key of Object.keys(apiStatus)) delete apiStatus[key];
  setSessionLostHandler(() => {});
}

// gate returns a promise-controlled response so tests can hold a request open deterministically.
export function gate() {
  let release;
  const opened = new Promise((resolve) => { release = resolve; });
  return { release, hold: async (spec) => { await opened; return spec; } };
}

export function makeRouter(routes = [], initial = '/') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [...routes, { path: '/:pathMatch(.*)*', component: { template: '<div class="stub-page" />' } }],
  });
  router.push(initial);
  return router;
}

// mountView mounts a view with a memory router so router-link / useRoute work.
export async function mountView(component, { path = '/', routePath, props = {}, global = {}, attachTo = document.body, settle = 5 } = {}) {
  const router = makeRouter(routePath ? [{ path: routePath, component: { template: '<div />' } }] : [], path);
  await router.isReady();
  const wrapper = mount(component, {
    props,
    attachTo,
    global: { plugins: [router], ...global },
  });
  await flush(settle);
  return { wrapper, router };
}

export const text = (wrapper) => wrapper.text().replace(/\s+/g, ' ').trim();

export const bodyText = () => document.body.textContent.replace(/\s+/g, ' ').trim();

export function findButton(wrapper, matcher) {
  return wrapper
    .findAll('button')
    .find((b) => (matcher instanceof RegExp ? matcher.test(b.text()) : b.text().trim() === matcher));
}

export function bodyButton(matcher) {
  return [...document.body.querySelectorAll('button')].find((b) => {
    const label = b.textContent.replace(/\s+/g, ' ').trim();
    return matcher instanceof RegExp ? matcher.test(label) : label === matcher;
  });
}

// Fake WebSocket that records instances so tests can drive messages by hand.
export class FakeWebSocket {
  static instances = [];
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.readyState = 0;
    this.sent = [];
    this.closed = false;
    this.binaryType = 'blob';
    FakeWebSocket.instances.push(this);
  }
  send(data) {
    this.sent.push(data);
  }
  close() {
    this.closed = true;
    this.readyState = 3;
    this.onclose?.({ code: 1000, reason: '' });
  }
  open() {
    this.readyState = 1;
    this.onopen?.({});
  }
  message(data) {
    this.onmessage?.({ data });
  }
  fail() {
    this.onerror?.({});
  }
  addEventListener(type, fn) {
    const prev = this[`on${type}`];
    this[`on${type}`] = prev ? (e) => { prev(e); fn(e); } : fn;
  }
  removeEventListener() {}
}

// Raw-DOM helpers for Teleported content (modals live in <body>, outside the wrapper).
export const byId = (id) => document.getElementById(id);
export const dialogEl = (index = 0) => [...document.body.querySelectorAll('[role="dialog"]')][index] || null;
export function setEl(el, value) {
  if (typeof el === 'string') el = document.getElementById(el);
  if (el.type === 'checkbox') {
    el.checked = !!value;
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return el;
  }
  el.value = value;
  el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
  return el;
}
export const submitEl = (form) => form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
export const pressKey = (key, target = document, init = {}) => target.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init }));

export function installFakeWebSocket() {
  const original = globalThis.WebSocket;
  FakeWebSocket.instances = [];
  globalThis.WebSocket = FakeWebSocket;
  return () => {
    globalThis.WebSocket = original;
    FakeWebSocket.instances = [];
  };
}

// importView loads a view. The shared test loader already expands the registry's
// import.meta.glob and fakes xterm / chart.js (see tests/helpers/stubs).
export async function importView(relativePath) {
  return (await import(`../../../src/${relativePath}`)).default;
}

// installViteGlobShim is kept for tests that still call it; the shared loader
// handles import.meta.glob natively, so it does nothing.
export function installViteGlobShim() {}

// defineInventorySuite registers the scenarios shared by the Images, Volumes and
// Networks pages (list / empty / error / search / remove / prune / cleanup).
export function defineInventorySuite(cfg) {
  const { label, component, listPath, wrap, a, b, deletePath, removeLabel, prune } = cfg;
  const toast = () => ({ ...sharedState.toast });
  let api;
  let wrapper;
  let router;

  beforeEach(() => {
    resetDom();
    resetSession();
    signIn(ADMIN);
  });
  afterEach(() => {
    wrapper?.unmount();
    wrapper = null;
    api?.restore();
    resetDom();
    resetSession();
  });

  const routes = (extra = {}) => ({
    [`GET ${listPath}`]: { body: wrap([a.item, b.item]) },
    'GET /api/containers': { body: [] },
    ...extra,
  });
  const open = async (extra = {}, path = '/') => {
    api = mockApi(routes(extra));
    ({ wrapper, router } = await mountView(component, { path }));
    return wrapper;
  };
  const dialog = () => document.body.querySelector('[role="dialog"]');
  const dialogButton = (name) => [...dialog().querySelectorAll('button')].find((x) => x.textContent.trim() === name);
  const removeButton = (x) => document.body.querySelector(`button[aria-label="${removeLabel(x.item)}"]`);
  const deletes = () => api.calls.filter((c) => c.method === 'DELETE');
  const pruneButton = () => wrapper.findAll('button').find((x) => x.text().includes('Prune Unused'));

  test(`${label}: renders every row and the total count`, async () => {
    await open();
    assert.match(text(wrapper), /2 Total/);
    assert.equal(wrapper.findAll('tbody tr').length, 2);
    assert.match(text(wrapper), a.rowText);
    assert.match(text(wrapper), b.rowText);
    assert.equal(api.callsTo('GET', listPath).length, 1);
    assert.match(api.callsTo('GET', listPath)[0].headers.authorization, /^Bearer /);
    assert.equal(dialog(), null, 'no dialog until a destructive action is requested');
  });

  test(`${label}: shows a loading spinner until the list arrives`, async () => {
    const g = gate();
    api = mockApi(routes({ [`GET ${listPath}`]: () => g.hold({ body: wrap([a.item]) }) }));
    ({ wrapper } = await mountView(component, { path: '/', settle: 1 }));
    assert.ok(wrapper.find('[role="status"]').exists());
    g.release();
    await flush();
    assert.equal(wrapper.find('[role="status"]').exists(), false);
    assert.match(text(wrapper), /1 Total/);
  });

  test(`${label}: shows the empty state for an empty list`, async () => {
    await open({ [`GET ${listPath}`]: { body: wrap([]) } });
    assert.match(text(wrapper), /0 Total/);
    assert.match(text(wrapper), cfg.emptyText);
  });

  test(`${label}: shows the server error (403) in the table and as an error toast`, async () => {
    await open({ [`GET ${listPath}`]: { status: 403, body: { error: 'Not allowed to list' } } });
    assert.match(text(wrapper), /Not allowed to list/);
    assert.equal(toast().type, 'error');
    assert.equal(toast().message, 'Not allowed to list');
  });

  test(`${label}: falls back to a generic message for a non-JSON failure`, async () => {
    await open({ [`GET ${listPath}`]: { status: 502, text: 'bad gateway' } });
    assert.match(text(wrapper), cfg.fetchFailText);
  });

  test(`${label}: reports an unreachable server`, async () => {
    await open({ [`GET ${listPath}`]: { networkError: true } });
    assert.match(text(wrapper), /The server could not be reached\./);
    assert.equal(toast().type, 'error');
  });

  test(`${label}: search narrows the rows and shows the empty state when nothing matches`, async () => {
    await open();
    const input = wrapper.find('input[type="text"]');
    await input.setValue(a.search.toUpperCase());
    assert.equal(wrapper.findAll('tbody tr').length, 1);
    assert.match(text(wrapper), a.rowText);
    assert.doesNotMatch(text(wrapper), b.rowText);
    await input.setValue('definitely-not-present');
    assert.match(text(wrapper), cfg.emptyText);
    await input.setValue('   ');
    assert.equal(wrapper.findAll('tbody tr').length, 2, 'whitespace-only search shows everything');
  });

  test(`${label}: cancelling, Escape and a backdrop click never send the delete`, async () => {
    await open();
    for (const dismiss of [
      () => dialogButton('Cancel').click(),
      () => document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })),
      () => document.body.querySelector('.modal-overlay').click(),
    ]) {
      removeButton(a).click();
      await flush();
      assert.ok(dialog(), 'confirmation dialog is shown');
      assert.match(dialog().textContent, cfg.removeTitle);
      dismiss();
      await flush();
      assert.equal(dialog(), null);
    }
    assert.equal(deletes().length, 0);
  });

  test(`${label}: confirming removes the item with the right request and reloads the list`, async () => {
    let removed = false;
    await open({
      [`GET ${listPath}`]: () => ({ body: wrap(removed ? [b.item] : [a.item, b.item]) }),
      [`DELETE ${deletePath(a.item)}`]: () => {
        removed = true;
        return { body: {} };
      },
    });
    removeButton(a).click();
    await flush();
    dialogButton('Confirm').click();
    await flush();
    const [del] = deletes();
    assert.equal(del.path, deletePath(a.item));
    assert.equal(del.query.node_id, undefined, 'standalone mode sends no node_id');
    assert.equal(deletes().length, 1);
    assert.equal(dialog(), null);
    assert.equal(toast().type, 'success');
    assert.equal(api.callsTo('GET', listPath).length, 2);
    assert.match(text(wrapper), /1 Total/);
  });

  test(`${label}: a rejected delete (409) shows the server message and keeps the item`, async () => {
    await open({ [`DELETE ${deletePath(a.item)}`]: { status: 409, body: { error: 'in use by container web' } } });
    removeButton(a).click();
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().type, 'error');
    assert.equal(toast().message, 'in use by container web');
    assert.equal(api.callsTo('GET', listPath).length, 1, 'the list is not reloaded after a failure');
    assert.match(text(wrapper), a.rowText);
  });

  test(`${label}: a 403 on delete (restricted user) is reported`, async () => {
    await open({ [`DELETE ${deletePath(a.item)}`]: { status: 403, body: { error: 'Deleting is disabled' } } });
    removeButton(a).click();
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().message, 'Deleting is disabled');
  });

  test(`${label}: a network failure on delete shows a connection error`, async () => {
    await open({ [`DELETE ${deletePath(a.item)}`]: { networkError: true } });
    removeButton(a).click();
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().message, 'Connection error');
    assert.equal(dialog(), null);
  });

  test(`${label}: double clicking Confirm sends a single delete and the button is disabled while processing`, async () => {
    const g = gate();
    await open({ [`DELETE ${deletePath(a.item)}`]: () => g.hold({ body: {} }) });
    removeButton(a).click();
    await flush();
    const confirm = dialog().querySelector('.modal-btn.confirm');
    confirm.click();
    confirm.click();
    await flush(2);
    assert.equal(dialog().querySelector('.modal-btn.confirm').disabled, true);
    assert.equal(dialogButton('Cancel').disabled, true);
    assert.match(dialog().textContent, /Processing\.\.\./);
    g.release();
    await flush();
    assert.equal(deletes().length, 1);
  });

  test(`${label}: the dialog cannot be dismissed while the delete is running`, async () => {
    const g = gate();
    await open({ [`DELETE ${deletePath(a.item)}`]: () => g.hold({ body: {} }) });
    removeButton(a).click();
    await flush();
    dialogButton('Confirm').click();
    await flush(2);
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    document.body.querySelector('.modal-overlay')?.click();
    await flush(2);
    assert.ok(dialog(), 'still open while processing');
    g.release();
    await flush();
    assert.equal(dialog(), null);
  });

  test(`${label}: prune asks for confirmation, then posts the chosen options`, async () => {
    await open({ [`POST ${prune.path}`]: { body: prune.response || { Report: { SpaceReclaimed: 2048 } } } });
    await pruneButton().trigger('click');
    await flush();
    assert.match(dialog().textContent, prune.title);
    assert.match(dialog().textContent, /this node/);
    assert.equal(api.callsTo('POST', prune.path).length, 0, 'nothing is sent before confirming');
    assert.notEqual(pruneButton().attributes('disabled'), undefined, 'the trigger is disabled while the dialog is open');

    const boxes = dialog().querySelectorAll('input[type="checkbox"]');
    boxes[0].checked = true;
    boxes[0].dispatchEvent(new Event('change', { bubbles: true }));
    await flush();
    dialogButton('Confirm').click();
    await flush();
    const [post] = api.callsTo('POST', prune.path);
    assert.equal(post.headers['content-type'], 'application/json');
    assert.deepEqual(post.json, { remove_containers: true, ...(prune.extraBody || {}) });
    assert.equal(toast().type, 'success');
    assert.match(toast().message, prune.successText);
    assert.equal(api.callsTo('GET', listPath).length, 2);
  });

  test(`${label}: cancelling the prune confirmation sends nothing`, async () => {
    await open();
    await pruneButton().trigger('click');
    await flush();
    dialogButton('Cancel').click();
    await flush();
    assert.equal(dialog(), null);
    assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
  });

  test(`${label}: prune failures are listed in an error toast`, async () => {
    await open({ [`POST ${prune.path}`]: { status: 500, body: { error: 'daemon busy' } } });
    await pruneButton().trigger('click');
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().title, 'Prune incomplete');
    assert.match(toast().message, /local: daemon busy/);
    assert.equal(toast().type, 'error');
  });

  test(`${label}: a prune that cannot reach the server shows a connection error`, async () => {
    await open({ [`POST ${prune.path}`]: { networkError: true } });
    await pruneButton().trigger('click');
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().message, 'Connection error');
  });

  test(`${label}: hub mode shows the node column, filters by node and targets the node when removing`, async () => {
    sharedState.deploymentMode = 'hub';
    sharedState.localNodeId = 'hub-1';
    await open({
      [`GET ${listPath}`]: { body: wrap([{ ...a.item, node_id: 'edge-a' }, { ...b.item, node_id: 'edge-b' }]) },
      [`DELETE ${deletePath(a.item)}`]: { body: {} },
    });
    assert.ok(wrapper.findAll('th').some((th) => th.text() === 'Node'));
    assert.match(text(wrapper), /edge-a/);
    assert.match(text(wrapper), /edge-b/);

    const select = wrapper.find('select');
    assert.deepEqual(select.findAll('option').map((o) => o.text()), ['All nodes', 'edge-a', 'edge-b', 'hub-1']);
    await select.setValue('edge-b');
    await flush();
    assert.equal(wrapper.findAll('tbody tr').length, 1);
    assert.equal(router.currentRoute.value.query.node, 'edge-b');
    await select.setValue('all');
    await flush();
    assert.equal(router.currentRoute.value.query.node, undefined);

    removeButton(a).click();
    await flush();
    assert.match(dialog().textContent, /edge-a/);
    dialogButton('Confirm').click();
    await flush();
    assert.equal(deletes()[0].query.node_id, 'edge-a');
  });

  test(`${label}: hub mode prune runs once per node and reports partial failures`, async () => {
    sharedState.deploymentMode = 'hub';
    sharedState.localNodeId = 'hub-1';
    await open({
      [`GET ${listPath}`]: { body: wrap([{ ...a.item, node_id: 'edge-a' }, { ...b.item, node_id: 'edge-b' }]) },
      [`POST ${prune.path}`]: (req) =>
        req.query.node_id === 'edge-b' ? { status: 502, body: { error: 'node offline' } } : { body: { Warning: 'partly pruned' } },
    });
    await pruneButton().trigger('click');
    await flush();
    assert.match(dialog().textContent, /all 3 nodes/);
    dialogButton('Confirm').click();
    await flush();
    assert.deepEqual(api.callsTo('POST', prune.path).map((c) => c.query.node_id).sort(), ['edge-a', 'edge-b', 'hub-1']);
    assert.equal(toast().title, 'Prune incomplete');
    assert.match(toast().message, /edge-b: node offline/);
  });

  test(`${label}: a node query parameter pre-selects the node filter`, async () => {
    sharedState.deploymentMode = 'hub';
    await open({ [`GET ${listPath}`]: { body: wrap([{ ...a.item, node_id: 'edge-a' }, { ...b.item, node_id: 'edge-b' }]) } }, '/?node=edge-a');
    assert.equal(wrapper.findAll('tbody tr').length, 1);
    assert.equal(wrapper.find('select').element.value, 'edge-a');
  });

  test(`${label}: a response arriving after unmount is ignored`, async () => {
    const g = gate();
    api = mockApi(routes({ [`GET ${listPath}`]: () => g.hold({ status: 500, body: { error: 'late failure' } }) }));
    ({ wrapper } = await mountView(component, { path: '/', settle: 1 }));
    wrapper.unmount();
    wrapper = null;
    g.release();
    await flush();
    assert.notEqual(toast().message, 'late failure');
    assert.equal(toast().visible, false);
  });

  test(`${label}: the shared container poll stops when the page is unmounted`, async (context) => {
    context.mock.timers.enable({ apis: ['setInterval'] });
    await open();
    const before = api.callsTo('GET', '/api/containers').length;
    assert.ok(before >= 1);
    context.mock.timers.tick(8000);
    await flush();
    assert.equal(api.callsTo('GET', '/api/containers').length, before + 1, 'polls every 8 seconds while mounted');
    wrapper.unmount();
    wrapper = null;
    context.mock.timers.tick(24000);
    await flush();
    assert.equal(api.callsTo('GET', '/api/containers').length, before + 1, 'no polling after unmount');
  });

}