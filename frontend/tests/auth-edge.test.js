import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import {
  endServerSession,
  notifySessionLost,
  refreshSession,
  setSessionLostHandler,
  storeSessionTokens,
  waitForRefresh,
} from '../src/utils/authRefresh.js';
import { apiFetch, apiStatus, isCredentialRejection } from '../src/utils/apiFetch.js';
import { secureStorage } from '../src/utils/storage.js';
import { mockApi } from './helpers/mockApi.js';

const makeJwt = (payload) => {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(payload)}.sig`;
};

const originalStorage = globalThis.localStorage;
const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
let api;

const setLocks = (locks) => Object.defineProperty(globalThis, 'navigator', { configurable: true, value: locks ? { locks } : undefined });

beforeEach(() => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  setLocks(null);
  for (const path of Object.keys(apiStatus)) delete apiStatus[path];
  setSessionLostHandler(() => {});
});

afterEach(() => {
  api?.restore();
  api = null;
  if (originalStorage === undefined) delete globalThis.localStorage;
  else globalThis.localStorage = originalStorage;
  if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
  else delete globalThis.navigator;
  setSessionLostHandler(() => {});
});

test('a session-lost handler that is not a function is replaced by a harmless one', () => {
  let calls = 0;
  setSessionLostHandler(() => { calls += 1; });
  notifySessionLost();
  assert.equal(calls, 1);
  setSessionLostHandler('not a function');
  assert.doesNotThrow(() => notifySessionLost());
  assert.equal(calls, 1, 'the previous handler was dropped');
});

test('refreshSession uses the global fetch, stores the new pair and shares one request between callers', async () => {
  api = mockApi({ 'POST /api/token/refresh': { body: { access_token: 'new-access', refresh_token: 'new-refresh' } } });
  secureStorage.setItem('token', 'old-access');
  secureStorage.setItem('refresh_token', 'old-refresh');
  const [a, b] = await Promise.all([refreshSession('old-access'), refreshSession('old-access')]);
  assert.deepEqual([a, b], ['refreshed', 'refreshed']);
  assert.equal(api.calls.length, 1, 'concurrent callers wait for a single refresh');
  assert.equal(api.calls[0].body, 'refresh_token=old-refresh');
  assert.equal(secureStorage.getItem('token'), 'new-access');
  assert.equal(secureStorage.getItem('refresh_token'), 'new-refresh');
});

test('refreshSession reports rejected for a refused token and unavailable for server trouble', async () => {
  secureStorage.setItem('refresh_token', 'r');
  api = mockApi({ 'POST /api/token/refresh': { status: 401, body: {} } });
  assert.equal(await refreshSession('t'), 'rejected');
  api.restore();
  api = mockApi({ 'POST /api/token/refresh': { status: 503, body: {} } });
  assert.equal(await refreshSession('t'), 'unavailable');
  api.restore();
  api = mockApi({ 'POST /api/token/refresh': { body: { access_token: 'only-access' } } });
  assert.equal(await refreshSession('t'), 'unavailable', 'an answer without both tokens is not a refresh');
  assert.equal(secureStorage.getItem('token'), null);
});

test('waitForRefresh returns immediately when idle and swallows a failed refresh', async () => {
  await waitForRefresh();
  setLocks({ request: () => Promise.reject(new Error('lock manager failed')) });
  secureStorage.setItem('refresh_token', 'r');
  const failing = refreshSession('t');
  const waiting = waitForRefresh();
  await assert.rejects(failing, /lock manager failed/);
  await waiting;
  setLocks(null);
  api = mockApi({ 'POST /api/token/refresh': { status: 401, body: {} } });
  assert.equal(await refreshSession('t'), 'rejected', 'the failed attempt did not leave a stuck refresh behind');
});

test('endServerSession posts the logout with the token through the global fetch and ignores failures', async () => {
  api = mockApi({ 'POST /api/user/logout': { status: 204 } });
  await endServerSession();
  assert.equal(api.calls.length, 0, 'nothing to end without a token');
  storeSessionTokens({ access_token: 'tok' });
  await endServerSession();
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].headers.authorization, 'Bearer tok');
  api.restore();
  api = mockApi({ 'POST /api/user/logout': { networkError: true } });
  await assert.doesNotReject(() => endServerSession());
});

test('isCredentialRejection treats a missing method as GET', () => {
  assert.equal(isCredentialRejection(undefined, '/api/user/change-password', { error: 'Current password is incorrect' }), false);
  assert.equal(isCredentialRejection(null, '/api/tokens', { error: 'password is incorrect' }), false);
});

test('a 401 from a credential endpoint whose body is not JSON is treated as an expired session', async () => {
  let lost = 0;
  setSessionLostHandler(() => { lost += 1; });
  api = mockApi({ 'POST /api/user/change-password': { status: 401, text: 'Unauthorized' } });
  secureStorage.setItem('token', makeJwt({ sid: 's1', exp: Math.floor(Date.now() / 1000) + 3600 }));
  const res = await apiFetch('/api/user/change-password', { method: 'POST', body: 'x' });
  assert.equal(res.status, 401);
  assert.equal(lost, 1, 'without a recognisable wrong-password answer the session is considered over');
  assert.equal(api.calls.length, 1, 'there was no refresh token to retry with');
});

test('a wrong-password 401 from a credential endpoint does not end the session', async () => {
  let lost = 0;
  setSessionLostHandler(() => { lost += 1; });
  api = mockApi({ 'POST /api/user/change-password': { status: 401, body: { error: 'Current password is incorrect' } } });
  secureStorage.setItem('token', makeJwt({ sid: 's1', exp: Math.floor(Date.now() / 1000) + 3600 }));
  const res = await apiFetch('/api/user/change-password', { method: 'POST', body: 'x' });
  assert.equal(res.status, 401);
  assert.equal(lost, 0);
});
