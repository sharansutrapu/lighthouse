import './helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from './helpers/mockApi.js';
import { resetDom } from './helpers/dom.js';
import { secureStorage } from '../src/utils/storage.js';
import { sharedState } from '../src/utils/sharedState.js';

const { default: router } = await import('../src/router/index.js');

const nowSec = () => Math.floor(Date.now() / 1000);
const jwt = (claims) => {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'none' })}.${encode(claims)}.sig`;
};
let api;

beforeEach(async () => {
  resetDom();
  api = mockApi({ 'GET /api/config': { body: { mode: 'standalone' } } });
  await router.replace('/login').catch(() => {});
  sharedState.configLoaded = false;
});

afterEach(() => {
  api.restore();
  secureStorage.clear();
  resetDom();
});

test('every lazily loaded route component resolves to a Vue component', async () => {
  const lazy = router.getRoutes().filter((r) => typeof r.components?.default === 'function');
  assert.ok(lazy.length >= 20, `expected the core and feature routes, found ${lazy.length}`);
  for (const record of lazy) {
    const loaded = await record.components.default();
    const component = loaded.default ?? loaded;
    assert.ok(component && ('render' in component || 'setup' in component), `${record.path} did not load a component`);
  }
});

test('a route without a title falls back to the bare app name', async () => {
  const remove = router.addRoute({ path: '/untitled-test-page', component: { render: () => null } });
  try {
    document.title = 'stale';
    await router.push('/untitled-test-page');
    assert.equal(router.currentRoute.value.path, '/untitled-test-page');
    assert.equal(document.title, 'LightHouse');
  } finally {
    remove();
  }
});

test('an expired token is renewed by the guard itself when the config is already loaded', async () => {
  const fresh = jwt({ sid: 'renewed', exp: nowSec() + 3600, is_admin: true });
  api.restore();
  api = mockApi({ 'POST /api/token/refresh': { body: { access_token: fresh, refresh_token: 'r2' } } });
  sharedState.configLoaded = true;
  secureStorage.setItem('token', jwt({ exp: nowSec() - 60 }));
  secureStorage.setItem('refresh_token', 'r1');

  await router.push('/admin');
  assert.equal(router.currentRoute.value.path, '/admin', 'the renewed token carries the admin claim, so the admin page opens');
  assert.equal(secureStorage.getItem('token'), fresh);
  assert.equal(api.callsTo('POST', '/api/token/refresh').length, 1);
  assert.equal(api.callsTo('GET', '/api/config').length, 0, 'the config was not requested again');
});
