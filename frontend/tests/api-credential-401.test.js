import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { setSessionLostHandler } from '../src/utils/authRefresh.js';
import { apiFetch, apiStatus, isCredentialRejection } from '../src/utils/apiFetch.js';
import { secureStorage } from '../src/utils/storage.js';

function makeJwt(payload) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(payload)}.sig`;
}

const originalStorage = globalThis.localStorage;
const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

beforeEach(() => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: undefined });
  for (const path of Object.keys(apiStatus)) delete apiStatus[path];
  setSessionLostHandler(() => {});
});

afterEach(() => {
  if (originalStorage === undefined) delete globalThis.localStorage;
  else globalThis.localStorage = originalStorage;
  if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
  else delete globalThis.navigator;
  setSessionLostHandler(() => {});
});

test('isCredentialRejection only matches wrong password/code answers from the credential endpoints', () => {
  const wrongPassword = { error: 'Current password is incorrect' };
  assert.equal(isCredentialRejection('POST', '/api/user/change-password', wrongPassword), true);
  assert.equal(isCredentialRejection('post', '/api/user/mfa/disable', wrongPassword), true);
  assert.equal(isCredentialRejection('POST', '/api/tokens', wrongPassword), true);
  assert.equal(isCredentialRejection('POST', '/api/user/mfa/enable', { error: 'Invalid verification code' }), true);

  assert.equal(isCredentialRejection('POST', '/api/user/change-password', { error: 'Authentication required' }), false);
  assert.equal(isCredentialRejection('POST', '/api/user/change-password', { error: 'User not found' }), false);
  assert.equal(isCredentialRejection('POST', '/api/tokens', { error: 'Current password is incorrect', code: 'SESSION_REVOKED' }), false);
  assert.equal(isCredentialRejection('GET', '/api/tokens', wrongPassword), false);
  assert.equal(isCredentialRejection('POST', '/api/containers', wrongPassword), false);
  assert.equal(isCredentialRejection('POST', '/api/tokens', null), false);
});

for (const [path, body] of [
  ['/api/user/change-password', { error: 'Current password is incorrect' }],
  ['/api/user/mfa/enable', { error: 'Invalid verification code' }],
  ['/api/user/mfa/disable', { error: 'Invalid verification code' }],
  ['/api/tokens', { error: 'Current password is incorrect' }],
]) {
  test(`a wrong credential on ${path} neither refreshes, retries nor ends the session`, async (context) => {
    secureStorage.setItem('token', makeJwt({ sid: 'cred', exp: Math.floor(Date.now() / 1000) + 3600 }));
    secureStorage.setItem('refresh_token', 'ref-cred');
    let sessionLost = 0;
    setSessionLostHandler(() => { sessionLost += 1; });
    const urls = [];
    context.mock.method(globalThis, 'fetch', async (input) => {
      urls.push(input);
      return Response.json(body, { status: 401 });
    });

    const res = await apiFetch(path, { method: 'POST', body: '{}' });
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), body);
    assert.deepEqual(urls, [path]);
    assert.equal(sessionLost, 0);
  });
}

test('a real session failure on a credential endpoint still refreshes and signs out', async (context) => {
  secureStorage.setItem('token', makeJwt({ sid: 'cred2', exp: Math.floor(Date.now() / 1000) + 3600 }));
  secureStorage.setItem('refresh_token', 'ref-cred2');
  let sessionLost = 0;
  setSessionLostHandler(() => { sessionLost += 1; });
  context.mock.method(globalThis, 'fetch', async (input) => {
    if (input === '/api/token/refresh') return new Response('', { status: 401 });
    return Response.json({ error: 'Authentication required' }, { status: 401 });
  });

  const res = await apiFetch('/api/user/change-password', { method: 'POST', body: '{}' });
  assert.equal(res.status, 401);
  assert.equal(sessionLost, 1);
});
