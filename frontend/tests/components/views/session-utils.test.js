import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { secureStorage, parseJwt } from '../../../src/utils/storage.js';
import { createAuthenticatedWebSocket } from '../../../src/utils/wsAuth.js';
import {
  sharedState, fetchCurrentUser, fetchSystemStats, userCanStart, userCanStop, userCanRestart, userCanDelete, userCanShell,
  applyTheme, toggleTheme, initThemeListener, getSystemTheme, resolveTheme, showToast,
} from '../../../src/utils/sharedState.js';
import { getAPIError, unavailableNodes, apiFetch } from '../../../src/utils/apiFetch.js';
import { resetSession, signIn, makeJwt, installFakeWebSocket, FakeWebSocket, ADMIN } from './_helpers.js';

let api;

beforeEach(() => {
  resetDom();
  resetSession();
  sharedState.themePreference = 'auto';
});
afterEach(() => {
  api?.restore();
  api = null;
  resetDom();
  resetSession();
});

// ---- storage ----------------------------------------------------------------

test('secureStorage round-trips strings, numbers, objects and booleans', () => {
  secureStorage.setItem('s', 'hello world');
  secureStorage.setItem('n', 42);
  secureStorage.setItem('o', { a: [1, 2], b: 'ü€' });
  secureStorage.setItem('t', true);
  secureStorage.setItem('f', false);
  assert.equal(secureStorage.getItem('s'), 'hello world');
  assert.equal(secureStorage.getItem('n'), 42);
  assert.deepEqual(secureStorage.getItem('o'), { a: [1, 2], b: 'ü€' });
  assert.equal(secureStorage.getItem('t'), true);
  assert.equal(secureStorage.getItem('f'), false);
});

test('secureStorage obfuscates values, prefixes keys and tolerates missing or corrupt entries', () => {
  secureStorage.setItem('token', 'plain-secret');
  const raw = localStorage.getItem('dl_token');
  assert.ok(raw);
  assert.doesNotMatch(raw, /plain-secret/);
  assert.equal(secureStorage.getItem('absent'), null);
  localStorage.setItem('dl_broken', '%%%not-base64%%%');
  assert.equal(secureStorage.getItem('broken'), null);
  localStorage.setItem('dl_empty', '');
  assert.equal(secureStorage.getItem('empty'), null);
});

test('secureStorage removeItem and clear only touch its own keys', () => {
  secureStorage.setItem('a', 1);
  secureStorage.setItem('b', 2);
  localStorage.setItem('unrelated', 'keep');
  secureStorage.removeItem('a');
  assert.equal(secureStorage.getItem('a'), null);
  assert.equal(secureStorage.getItem('b'), 2);
  secureStorage.clear();
  assert.equal(secureStorage.getItem('b'), null);
  assert.equal(localStorage.getItem('unrelated'), 'keep');
});

test('parseJwt reads claims without verification and rejects malformed tokens', () => {
  assert.deepEqual(parseJwt(makeJwt({ sub: 'x', is_admin: true, exp: 5 })), { sid: 'test-session', exp: 5, sub: 'x', is_admin: true });
  const urlSafe = `a.${Buffer.from(JSON.stringify({ name: 'üñí?>>' })).toString('base64url')}.c`;
  assert.equal(parseJwt(urlSafe).name, 'üñí?>>');
  assert.equal(parseJwt(''), null);
  assert.equal(parseJwt(null), null);
  assert.equal(parseJwt('one-segment'), null);
  assert.equal(parseJwt('a.!!!.c'), null);
  assert.equal(parseJwt(`a.${Buffer.from('not json').toString('base64url')}.c`), null);
});

// ---- wsAuth -----------------------------------------------------------------

test('createAuthenticatedWebSocket sends the session token as a subprotocol on the current host', () => {
  const restore = installFakeWebSocket();
  try {
    signIn(ADMIN);
    const ws = createAuthenticatedWebSocket('/ws/logs/abc?x=1');
    assert.equal(ws.url, 'ws://localhost:8000/ws/logs/abc?x=1');
    assert.deepEqual(ws.protocols, ['lighthouse-auth', secureStorage.getItem('token')]);
    assert.equal(FakeWebSocket.instances.length, 1);
  } finally {
    restore();
  }
});

test('createAuthenticatedWebSocket passes a null token when signed out', () => {
  const restore = installFakeWebSocket();
  try {
    const ws = createAuthenticatedWebSocket('/ws/events');
    assert.deepEqual(ws.protocols, ['lighthouse-auth', null]);
  } finally {
    restore();
  }
});

// ---- apiFetch helpers ----------------------------------------------------------

test('getAPIError prefers the server message and falls back for non-JSON or empty bodies', async () => {
  assert.equal(await getAPIError(Response.json({ error: 'Denied' }, { status: 403 })), 'Denied');
  assert.equal(await getAPIError(new Response('<html>', { status: 502 })), 'Request failed.');
  assert.equal(await getAPIError(Response.json({ error: '' }), 'custom'), 'custom');
  assert.equal(await getAPIError(Response.json({ error: { nested: true } }), 'custom'), 'custom');
  assert.equal(await getAPIError(Response.json({}), 'x'), 'x');
});

test('unavailableNodes de-duplicates names and ignores malformed headers', () => {
  const withHeader = (value) => new Response('', { headers: value === undefined ? {} : { 'X-LightHouse-Unavailable-Nodes': value } });
  assert.deepEqual(unavailableNodes(withHeader(JSON.stringify(['a', 'a', ' ', 'b', 3]))), ['a', 'b']);
  assert.deepEqual(unavailableNodes(withHeader('not json')), []);
  assert.deepEqual(unavailableNodes(withHeader('{"a":1}')), []);
  assert.deepEqual(unavailableNodes(withHeader(undefined)), []);
});

test('apiFetch always sends the client header and the bearer token unless noAuth is requested', async () => {
  signIn(ADMIN);
  api = mockApi({ 'GET /api/x': { body: {} }, 'POST /api/token': { body: {} } });
  await apiFetch('/api/x');
  const [authed] = api.callsTo('GET', '/api/x');
  assert.equal(authed.headers['x-lighthouse-client'], 'web');
  assert.equal(authed.headers.authorization, `Bearer ${secureStorage.getItem('token')}`);
  await apiFetch('/api/token', { method: 'POST', noAuth: true });
  const [anon] = api.callsTo('POST', '/api/token');
  assert.equal(anon.headers['x-lighthouse-client'], 'web');
  assert.equal(anon.headers.authorization, undefined);
});

// ---- sharedState: user and stats -------------------------------------------------

test('fetchCurrentUser reports "missing" without calling the API when signed out', async () => {
  api = mockApi({});
  assert.deepEqual(await fetchCurrentUser(), { status: 'missing', user: null });
  assert.equal(api.calls.length, 0);
});

test('fetchCurrentUser stores the profile on success', async () => {
  signIn(ADMIN);
  sharedState.currentUser = null;
  api = mockApi({ 'GET /api/user/me': { body: { id: 5, username: 'zed' } } });
  const result = await fetchCurrentUser();
  assert.equal(result.status, 'ok');
  assert.equal(sharedState.currentUser.username, 'zed');
});

test('fetchCurrentUser clears the stored session on 403 but keeps it for other failures', async (context) => {
  signIn(ADMIN);
  secureStorage.setItem('refresh_token', 'r');
  api = mockApi({ 'GET /api/user/me': { status: 403, body: { error: 'disabled' } } });
  assert.deepEqual(await fetchCurrentUser(), { status: 'forbidden', user: null });
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('refresh_token'), null);
  assert.equal(sharedState.currentUser, null);

  api.restore();
  signIn(ADMIN);
  api = mockApi({ 'GET /api/user/me': { status: 500, body: {} } });
  assert.equal((await fetchCurrentUser()).status, 'error');
  assert.notEqual(secureStorage.getItem('token'), null);

  context.mock.method(console, 'error', () => {});
  api.restore();
  api = mockApi({ 'GET /api/user/me': { networkError: true } });
  assert.equal((await fetchCurrentUser()).status, 'error');
  assert.notEqual(secureStorage.getItem('token'), null);
});

test('fetchSystemStats updates the stats and announces reconnection exactly once', async () => {
  signIn(ADMIN);
  sharedState.isBackendDisconnected = true;
  api = mockApi({ 'GET /api/system/stats': { body: { cpu: 12.5, cores: 0, memory: 1024, total_memory: 4096 } } });
  await fetchSystemStats();
  assert.deepEqual({ ...sharedState.systemStats }, { cpu: 12.5, cores: 1, memory: 1024, total_memory: 4096 });
  assert.equal(sharedState.isBackendDisconnected, false);
  assert.equal(sharedState.toast.title, 'Backend Reconnected');
  sharedState.toast.title = '';
  await fetchSystemStats();
  assert.equal(sharedState.toast.title, '', 'no second reconnect toast');
});

test('fetchSystemStats flags an unreachable backend once and does nothing when signed out', async (context) => {
  context.mock.method(console, 'error', () => {});
  api = mockApi({ 'GET /api/system/stats': { networkError: true } });
  await fetchSystemStats();
  assert.equal(api.calls.length, 0, 'signed out: no request');

  signIn(ADMIN);
  await fetchSystemStats();
  assert.equal(sharedState.isBackendDisconnected, true);
  assert.equal(sharedState.toast.title, 'Server Unreachable');
  assert.equal(sharedState.toast.type, 'error');
  sharedState.toast.title = '';
  await fetchSystemStats();
  assert.equal(sharedState.toast.title, '', 'the toast is not repeated on every failed poll');

  api.restore();
  api = mockApi({ 'GET /api/system/stats': { status: 500, body: {} } });
  sharedState.isBackendDisconnected = false;
  await fetchSystemStats();
  assert.equal(sharedState.isBackendDisconnected, true, 'an HTTP error also counts');
});

// ---- sharedState: permissions -----------------------------------------------------

test('permission helpers need both the server switch and the user flag; admins always pass', () => {
  const helpers = [
    [userCanStart, 'envStartPermission', 'can_start'],
    [userCanStop, 'envStopPermission', 'can_stop'],
    [userCanRestart, 'envRestartPermission', 'can_restart'],
    [userCanDelete, 'envDeletePermission', 'can_delete'],
    [userCanShell, 'envShellPermission', 'can_shell'],
  ];
  for (const [can, envKey, flag] of helpers) {
    sharedState[envKey] = false;
    assert.equal(can({ is_admin: true }), true, `${flag}: admin ignores the switch`);
    assert.equal(can({ [flag]: true }), false, `${flag}: switch off`);
    sharedState[envKey] = true;
    assert.equal(can({ [flag]: true }), true, `${flag}: both on`);
    assert.equal(can({ [flag]: 'true' }), false, `${flag}: only literal true counts`);
    assert.equal(can({}), false);
    assert.equal(can(null), false);
  }
});

// ---- sharedState: theme and toast ----------------------------------------------------

test('applyTheme persists the preference and updates the html attribute; unknown values mean auto', () => {
  applyTheme('dark');
  assert.equal(sharedState.theme, 'dark');
  assert.equal(secureStorage.getItem('theme'), 'dark');
  assert.equal(document.documentElement.getAttribute('data-theme'), 'dark');
  applyTheme('light');
  assert.equal(document.documentElement.getAttribute('data-theme'), 'light');
  applyTheme('system');
  assert.equal(sharedState.themePreference, 'auto');
  applyTheme('bogus');
  assert.equal(sharedState.themePreference, 'auto');
  assert.equal(secureStorage.getItem('theme'), 'auto');
});

test('toggleTheme flips between light and dark', () => {
  applyTheme('light');
  toggleTheme();
  assert.equal(sharedState.theme, 'dark');
  toggleTheme();
  assert.equal(sharedState.theme, 'light');
});

test('the system theme follows prefers-color-scheme and auto preference tracks changes until unsubscribed', () => {
  const original = window.matchMedia;
  let dark = false;
  const handlers = new Set();
  window.matchMedia = () => ({
    get matches() { return dark; },
    addEventListener: (_, fn) => handlers.add(fn),
    removeEventListener: (_, fn) => handlers.delete(fn),
  });
  try {
    assert.equal(getSystemTheme(), 'light');
    assert.equal(resolveTheme('auto'), 'light');
    assert.equal(resolveTheme('dark'), 'dark');
    applyTheme('auto');
    const stop = initThemeListener();
    assert.equal(handlers.size, 1);
    dark = true;
    handlers.forEach((fn) => fn());
    assert.equal(sharedState.theme, 'dark');
    applyTheme('light');
    dark = false;
    dark = true;
    handlers.forEach((fn) => fn());
    assert.equal(sharedState.theme, 'light', 'an explicit preference is not overridden by the OS');
    stop();
    assert.equal(handlers.size, 0, 'unsubscribing removes the listener');
  } finally {
    window.matchMedia = original;
  }
});

test('showToast shows the message and hides it after four seconds', (context) => {
  context.mock.timers.enable({ apis: ['setTimeout'] });
  showToast('Saved', 'All good', 'success');
  assert.deepEqual({ ...sharedState.toast }, { visible: true, title: 'Saved', message: 'All good', type: 'success' });
  context.mock.timers.tick(3999);
  assert.equal(sharedState.toast.visible, true);
  context.mock.timers.tick(1);
  assert.equal(sharedState.toast.visible, false);
});
