import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { secureStorage } from '../../../src/utils/storage.js';
import {
  resetSession, signIn, mountView, text, findButton, importView, installFakeWebSocket, FakeWebSocket, ADMIN, VIEWER,
} from './_helpers.js';

const Shell = await importView('views/Shell.vue');

const CID = 'abc123def456';
const running = { id: `${CID}7890`, name: '/web', state: 'running', node_id: 'local' };
let api;
let wrapper;
let router;
let restoreWs;
let observers;
const terminal = () => globalThis.__xterms.at(-1);
const socket = () => FakeWebSocket.instances.at(-1);

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  globalThis.__xterms = [];
  restoreWs = installFakeWebSocket();
  observers = [];
  globalThis.ResizeObserver = class {
    constructor(cb) { this.cb = cb; this.targets = []; this.disconnected = false; observers.push(this); }
    observe(el) { this.targets.push(el); }
    unobserve() {}
    disconnect() { this.disconnected = true; }
  };
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  restoreWs();
  resetDom();
  resetSession();
});

async function open({ path = `/shell?c=${CID}`, containers = [running], me = ADMIN, routes = {}, user = true } = {}) {
  sharedState.envShellPermission = true;
  api = mockApi({
    'GET /api/containers': { body: containers },
    'GET /api/user/me': { body: me },
    ...routes,
  });
  ({ wrapper, router } = await mountView(Shell, { path }));
  void user;
}
const pill = () => wrapper.find('.status-pill').text();

test('connects to the shell websocket with the session token and shows the container', async () => {
  await open();
  assert.equal(wrapper.find('h1').text(), '/web');
  assert.equal(wrapper.find('.shell-subtitle').text(), CID);
  assert.equal(FakeWebSocket.instances.length, 1);
  const ws = socket();
  assert.equal(ws.url, `ws://localhost:8000/ws/shell/${CID}?shell=%2Fbin%2Fsh`);
  assert.deepEqual(ws.protocols, ['lighthouse-auth', secureStorage.getItem('token')]);
  assert.equal(pill(), 'Connecting');
  assert.ok(terminal().opened, 'xterm is attached to the host element');
  assert.match(terminal().lines[0], /Connecting to container shell/);

  ws.open();
  await flush();
  assert.equal(pill(), 'Connected');
  assert.equal(terminal().focused, true);
  assert.deepEqual(ws.sent.map((s) => JSON.parse(s)), [{ type: 'resize', cols: 80, rows: 24 }]);
});

test('without a container id the page redirects to /containers and opens nothing', async () => {
  await open({ path: '/shell' });
  assert.equal(router.currentRoute.value.path, '/containers');
  assert.equal(FakeWebSocket.instances.length, 0);
  assert.equal(api.callsTo('GET', '/api/containers').length, 0);
});

test('terminal keystrokes are sent while connected and dropped otherwise', async () => {
  await open();
  terminal().dataHandler('ls');
  assert.deepEqual(socket().sent, [], 'not sent while still connecting');
  socket().open();
  await flush();
  socket().sent.length = 0;
  terminal().dataHandler('ls\r');
  assert.deepEqual(socket().sent, ['ls\r']);
});

test('terminal resize events send a resize frame; empty sizes are ignored', async () => {
  await open();
  socket().open();
  await flush();
  socket().sent.length = 0;
  terminal().resizeHandler({ cols: 120, rows: 40 });
  terminal().resizeHandler({ cols: 0, rows: 40 });
  assert.deepEqual(socket().sent.map((s) => JSON.parse(s)), [{ type: 'resize', cols: 120, rows: 40 }]);
});

test('output frames (text, binary and blob) are written to the terminal', async () => {
  await open();
  socket().open();
  socket().message('hello ');
  socket().message(new TextEncoder().encode('binary ').buffer);
  socket().message(new Blob(['blob']));
  await flush();
  assert.deepEqual(terminal().writes, ['hello ', 'binary ', 'blob']);
});

test('a restricted user without shell permission gets an explanation and no socket', async () => {
  await open({ me: { ...VIEWER, can_shell: false } });
  assert.match(wrapper.find('[role="alert"]').text(), /Shell access is not enabled for your account/);
  assert.equal(FakeWebSocket.instances.length, 0);
  assert.equal(globalThis.__xterms.length, 0);
});

test('a user needs both the server-wide switch and their own flag', async () => {
  await open({ me: { ...VIEWER, can_shell: true } });
  assert.equal(FakeWebSocket.instances.length, 1);
  wrapper.unmount();
  wrapper = null;
  api.restore();
  FakeWebSocket.instances = [];

  api = mockApi({ 'GET /api/containers': { body: [running] }, 'GET /api/user/me': { body: { ...VIEWER, can_shell: true } } });
  sharedState.envShellPermission = false;
  ({ wrapper } = await mountView(Shell, { path: `/shell?c=${CID}` }));
  assert.match(wrapper.find('[role="alert"]').text(), /not enabled/);
  assert.equal(FakeWebSocket.instances.length, 0);
});

test('a container that is not running is reported before any connection', async () => {
  await open({ containers: [{ ...running, state: 'exited' }] });
  assert.match(wrapper.find('[role="alert"]').text(), /Container must be running to open a shell\./);
  assert.equal(FakeWebSocket.instances.length, 0);
});

test('a node without shell capability is reported with the node name', async () => {
  await open({ containers: [{ ...running, node_id: 'edge-7', capabilities: { shell: false } }] });
  assert.match(wrapper.find('[role="alert"]').text(), /Shell access through edge-7 is not available yet\./);
  assert.equal(FakeWebSocket.instances.length, 0);
});

test('failed profile and container requests fall back to the cached profile and still try to connect', async (context) => {
  context.mock.method(console, 'error', () => {});
  await open({ routes: { 'GET /api/user/me': { networkError: true }, 'GET /api/containers': { networkError: true } } });
  assert.equal(FakeWebSocket.instances.length, 1);
});

test('a closed session shows "Session ended" and does not reconnect', async (context) => {
  await open();
  socket().open();
  await flush();
  context.mock.timers.enable({ apis: ['setTimeout'] });
  socket().close();
  await Promise.resolve();
  assert.equal(pill(), 'Session ended');
  assert.match(terminal().lines.at(-1), /Shell session closed/);
  context.mock.timers.tick(60000);
  assert.equal(FakeWebSocket.instances.length, 1);
});

test('connection errors reconnect with exponential backoff and give up after 8 attempts', async (context) => {
  await open();
  context.mock.timers.enable({ apis: ['setTimeout'] });
  const delays = [1000, 2000, 4000, 8000, 15000, 15000, 15000, 15000];
  for (const [index, delay] of delays.entries()) {
    socket().fail();
    await Promise.resolve();
    assert.equal(pill(), 'Disconnected');
    context.mock.timers.tick(delay - 1);
    assert.equal(FakeWebSocket.instances.length, index + 1, `waits the full ${delay}ms`);
    context.mock.timers.tick(1);
    assert.equal(FakeWebSocket.instances.length, index + 2);
  }
  socket().fail();
  context.mock.timers.tick(60000);
  assert.equal(FakeWebSocket.instances.length, 9, 'stops retrying after 8 reconnects');
  assert.match(terminal().lines.at(-1), /Connection error/);
});

test('a successful reconnect resets the backoff', async (context) => {
  await open();
  context.mock.timers.enable({ apis: ['setTimeout'] });
  socket().fail();
  context.mock.timers.tick(1000);
  socket().fail();
  context.mock.timers.tick(2000);
  assert.equal(FakeWebSocket.instances.length, 3);
  socket().open();
  socket().fail();
  context.mock.timers.tick(1000);
  assert.equal(FakeWebSocket.instances.length, 4, 'back to the 1s delay');
});

test('Reconnect starts a fresh socket, keeps the scrollback and is disabled while connecting', async () => {
  await open();
  assert.notEqual(findButton(wrapper, 'Reconnect').attributes('disabled'), undefined);
  socket().open();
  await flush();
  const first = socket();
  await findButton(wrapper, 'Reconnect').trigger('click');
  assert.equal(FakeWebSocket.instances.length, 2);
  assert.equal(first.closed, true, 'the previous socket is closed');
  assert.equal(globalThis.__xterms.length, 1, 'terminal is reused');
  assert.match(terminal().lines.at(-1), /Reconnecting to container shell/);
  assert.equal(terminal().cleared, 0);
  assert.equal(pill(), 'Connecting');
});

test('choosing another shell reconnects using that shell binary', async () => {
  await open();
  socket().open();
  await flush();
  await wrapper.find('#shell-binary').setValue('/bin/bash');
  await flush();
  assert.equal(FakeWebSocket.instances.length, 2);
  assert.match(socket().url, /\?shell=%2Fbin%2Fbash$/);
});

test('changing the container in the URL clears the terminal and connects to the new one', async () => {
  const other = { id: 'ffff00001111aaaa', name: '/db', state: 'running' };
  await open({ containers: [running, other] });
  socket().open();
  await flush();
  const first = socket();
  await router.push('/shell?c=ffff00001111');
  await flush();
  assert.equal(first.closed, true);
  assert.equal(terminal().cleared, 1);
  assert.match(socket().url, /\/ws\/shell\/ffff00001111\?/);
  assert.equal(wrapper.find('h1').text(), '/db');
});

test('removing the container from the URL closes the socket and returns to the list', async () => {
  await open();
  socket().open();
  await router.push('/shell');
  await flush();
  assert.equal(socket().closed, true);
  assert.equal(router.currentRoute.value.path, '/containers');
});

test('the terminal theme follows the application theme', async () => {
  await open();
  const original = sharedState.theme;
  sharedState.theme = original === 'dark' ? 'light' : 'dark';
  await flush();
  assert.equal(terminal().options.theme.background, sharedState.theme === 'light' ? '#f8fafc' : '#070c12');
  sharedState.theme = original;
  await flush();
  assert.equal(terminal().options.theme.background, original === 'light' ? '#f8fafc' : '#070c12');
});

test('a socket that throws on creation is reported', async () => {
  globalThis.WebSocket = class { constructor() { throw new Error('blocked by CSP'); } };
  await open();
  assert.match(wrapper.find('[role="alert"]').text(), /blocked by CSP/);
  assert.equal(pill(), 'Disconnected');
});

test('unmounting closes the socket, disposes the terminal, stops observing and cancels reconnects', async (context) => {
  await open();
  const ws = socket();
  ws.open();
  await flush();
  const term = terminal();
  wrapper.unmount();
  wrapper = null;
  assert.equal(ws.closed, true);
  assert.equal(term.disposed, true);
  assert.equal(observers.at(-1).disconnected, true);

  // a pending reconnect timer must not fire after unmount
  await open();
  context.mock.timers.enable({ apis: ['setTimeout'] });
  const count = FakeWebSocket.instances.length;
  socket().fail();
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(60000);
  assert.equal(FakeWebSocket.instances.length, count);
});

test('the back link returns to the container list', async () => {
  await open();
  assert.equal(wrapper.find('a.back-link').attributes('href'), '/containers');
  assert.match(text(wrapper), /Containers/);
});
