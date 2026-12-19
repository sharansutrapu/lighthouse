import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { secureStorage } from '../../../src/utils/storage.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { makeJwt, resetSession, installViteGlobShim } from './_helpers.js';

installViteGlobShim();
const { default: router } = await import('../../../src/router/index.js');

const nowSec = () => Math.floor(Date.now() / 1000);
let api;

function configRoute(body = {}) {
  return { 'GET /api/config': { body } };
}

async function go(path) {
  await router.push(path).catch(() => {});
  return router.currentRoute.value;
}

beforeEach(async () => {
  resetDom();
  resetSession();
  api = mockApi(configRoute({ mode: 'standalone', allow_start: true }));
  // park the router on a public page so every test starts from a known place
  await router.replace('/login').catch(() => {});
  sharedState.configLoaded = false;
});

afterEach(() => {
  api.restore();
  resetDom();
  resetSession();
});

test('signed-out visitors are sent to /login with the original target as redirect', async () => {
  const route = await go('/stacks?tab=x');
  assert.equal(route.path, '/login');
  assert.equal(route.query.redirect, '/stacks?tab=x');
});

test('/dashboard sends the visitor to /login without a redundant redirect', async () => {
  const route = await go('/dashboard');
  assert.equal(route.path, '/login');
  assert.equal(route.query.redirect, undefined);
});

test('the root path redirects to /dashboard and keeps the query', async () => {
  secureStorage.setItem('token', makeJwt({ is_admin: false }));
  const route = await go('/?foo=bar');
  assert.equal(route.path, '/dashboard');
  assert.equal(route.query.foo, 'bar');
});

test('a signed-in user reaches an authenticated page and the title is updated', async () => {
  secureStorage.setItem('token', makeJwt({ is_admin: false }));
  const route = await go('/stacks');
  assert.equal(route.path, '/stacks');
  assert.equal(document.title, 'Stack Studio (Compose) | LightHouse');
});

test('the login page is reachable without a token', async () => {
  const route = await go('/login?error=x');
  assert.equal(route.path, '/login');
  assert.equal(route.query.error, 'x');
  assert.equal(document.title, 'Sign In | LightHouse');
});

test('an expired token without a refresh token is cleared and the visitor is sent to login', async () => {
  secureStorage.setItem('token', makeJwt({ exp: nowSec() - 60 }));
  secureStorage.setItem('user', { id: 1 });
  const route = await go('/images');
  assert.equal(route.path, '/login');
  assert.equal(route.query.redirect, '/images');
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('user'), null);
});

test('an expired token with a refresh token is renewed instead of signing out', async () => {
  const fresh = makeJwt({ sid: 'renewed', exp: nowSec() + 3600 });
  api.restore();
  api = mockApi({
    ...configRoute(),
    'POST /api/token/refresh': { body: { access_token: fresh, refresh_token: 'r2' } },
  });
  secureStorage.setItem('token', makeJwt({ exp: nowSec() - 60 }));
  secureStorage.setItem('refresh_token', 'r1');
  const route = await go('/volumes');
  assert.equal(route.path, '/volumes');
  assert.equal(secureStorage.getItem('token'), fresh);
  assert.equal(secureStorage.getItem('refresh_token'), 'r2');
  assert.equal(api.callsTo('POST', '/api/token/refresh')[0].body, 'refresh_token=r1');
});

test('a refused refresh token ends up on the login page with credentials removed', async () => {
  api.restore();
  api = mockApi({ ...configRoute(), 'POST /api/token/refresh': { status: 401, body: { error: 'revoked' } } });
  secureStorage.setItem('token', makeJwt({ exp: nowSec() - 60 }));
  secureStorage.setItem('refresh_token', 'dead');
  const route = await go('/volumes');
  assert.equal(route.path, '/login');
  assert.equal(secureStorage.getItem('token'), null);
  assert.equal(secureStorage.getItem('refresh_token'), null);
});

test('admin-only routes bounce non-admins to the dashboard and admit admins', async () => {
  secureStorage.setItem('token', makeJwt({ is_admin: false }));
  assert.equal((await go('/admin')).path, '/dashboard');
  assert.equal((await go('/audit')).path, '/dashboard');

  secureStorage.setItem('token', makeJwt({ is_admin: true }));
  assert.equal((await go('/admin')).path, '/admin');
  assert.equal((await go('/audit')).path, '/audit');
});

test('a non-boolean is_admin claim is not treated as admin', async () => {
  secureStorage.setItem('token', makeJwt({ is_admin: 'true' }));
  assert.equal((await go('/admin')).path, '/dashboard');
});

test('/health requires admin or can_view_system_health', async () => {
  secureStorage.setItem('token', makeJwt({ is_admin: false }));
  assert.equal((await go('/health')).path, '/dashboard');

  secureStorage.setItem('token', makeJwt({ is_admin: false, can_view_system_health: 'yes' }));
  assert.equal((await go('/health')).path, '/dashboard', 'only a literal true grants access');

  secureStorage.setItem('token', makeJwt({ is_admin: false, can_view_system_health: true }));
  assert.equal((await go('/health')).path, '/health');

  secureStorage.setItem('token', makeJwt({ is_admin: true }));
  assert.equal((await go('/health')).path, '/health');
});

test('hub-only routes are blocked outside hub mode once config is loaded, and open in hub mode', async () => {
  secureStorage.setItem('token', makeJwt({ is_admin: true }));
  assert.equal((await go('/nodes')).path, '/dashboard');

  await go('/login');
  api.restore();
  api = mockApi(configRoute({ mode: 'hub', node_id: 'hub-1' }));
  sharedState.configLoaded = false;
  assert.equal((await go('/nodes')).path, '/nodes');
  assert.equal(sharedState.deploymentMode, 'hub');
  assert.equal(sharedState.localNodeId, 'hub-1');
});

test('hub-only routes are not blocked while the config could not be loaded', async () => {
  api.restore();
  api = mockApi({ 'GET /api/config': { status: 500, body: { error: 'boom' } } });
  const errors = [];
  const original = console.error;
  console.error = (...args) => errors.push(args);
  try {
    secureStorage.setItem('token', makeJwt({ is_admin: true }));
    assert.equal((await go('/nodes')).path, '/nodes');
    assert.equal(sharedState.configLoaded, false, 'a failed load is retried on the next navigation');
  } finally {
    console.error = original;
  }
});

test('config is loaded once per session and maps the server permissions', async () => {
  api.restore();
  api = mockApi(configRoute({ allow_start: false, allow_stop: true, allow_restart: false, allow_delete: true, allow_shell: true, mode: 'hub' }));
  secureStorage.setItem('token', makeJwt({ is_admin: false }));
  await go('/images');
  await go('/networks');
  assert.equal(api.callsTo('GET', '/api/config').length, 1);
  assert.equal(sharedState.envStartPermission, false);
  assert.equal(sharedState.envStopPermission, true);
  assert.equal(sharedState.envRestartPermission, false);
  assert.equal(sharedState.envDeletePermission, true);
  assert.equal(sharedState.envShellPermission, true);
  assert.equal(sharedState.configLoaded, true);
});

test('a network failure while loading config does not block navigation', async () => {
  api.restore();
  api = mockApi({ 'GET /api/config': { networkError: true } });
  const original = console.error;
  console.error = () => {};
  try {
    secureStorage.setItem('token', makeJwt({ is_admin: false }));
    assert.equal((await go('/images')).path, '/images');
    assert.equal(sharedState.configLoaded, false);
  } finally {
    console.error = original;
  }
});

test('a one-time SSO code is exchanged, stored and stripped from the URL', async () => {
  const access = makeJwt({ is_admin: false, sid: 'sso' });
  api.restore();
  api = mockApi({
    ...configRoute(),
    'POST /api/token/exchange': { body: { access_token: access, refresh_token: 'rt' } },
  });
  const route = await go('/images?code=a%26b&keep=1');
  const exchange = api.callsTo('POST', '/api/token/exchange')[0];
  assert.equal(exchange.body, 'code=a%26b');
  assert.equal(exchange.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(secureStorage.getItem('token'), access);
  assert.equal(secureStorage.getItem('refresh_token'), 'rt');
  assert.equal(route.path, '/images');
  assert.equal(route.query.code, undefined);
  assert.equal(route.query.keep, '1');
  assert.equal(route.query.error, undefined);
});

test('a failed SSO exchange reports an error on the login page and stores nothing', async () => {
  api.restore();
  api = mockApi({ ...configRoute(), 'POST /api/token/exchange': { status: 400, body: { error: 'bad code' } } });
  const route = await go('/login?code=zzz');
  assert.equal(route.path, '/login');
  assert.equal(route.query.code, undefined);
  assert.match(route.query.error, /Single sign-on could not be completed/);
  assert.equal(secureStorage.getItem('token'), null);
});

test('an SSO exchange that cannot reach the server also reports the error', async () => {
  api.restore();
  api = mockApi({ ...configRoute(), 'POST /api/token/exchange': { networkError: true } });
  const original = console.error;
  console.error = () => {};
  try {
    const route = await go('/login?code=zzz');
    assert.match(route.query.error, /Single sign-on/);
  } finally {
    console.error = original;
  }
});

test('an SSO response without an access token is treated as a failure', async () => {
  api.restore();
  api = mockApi({ ...configRoute(), 'POST /api/token/exchange': { body: {} } });
  const route = await go('/login?code=zzz');
  assert.match(route.query.error, /Single sign-on/);
  assert.equal(secureStorage.getItem('token'), null);
});

test('unknown routes render the NotFound page and need no authentication', async () => {
  const route = await go('/definitely/not/here');
  assert.equal(route.name, 'NotFound');
  assert.equal(route.params.pathMatch.join('/'), 'definitely/not/here');
  assert.equal(document.title, 'Page Not Found | LightHouse');
});

test('every core page route requires authentication', async () => {
  for (const path of ['/dashboard', '/containers', '/containers/abc', '/stacks', '/registries', '/logs', '/shell', '/gitops', '/scans', '/health']) {
    const route = await go(path);
    assert.equal(route.path, '/login', `${path} must redirect when signed out`);
  }
});

test('afterEach resets the layout scroll container only when the path changes', async () => {
  secureStorage.setItem('token', makeJwt({ is_admin: false }));
  document.body.innerHTML = '<div class="layout-body"></div>';
  const body = document.querySelector('.layout-body');
  await go('/images');
  body.scrollTop = 50;
  await go('/images?x=1');
  assert.equal(body.scrollTop, 50, 'same path keeps the scroll position');
  await go('/networks');
  assert.equal(body.scrollTop, 0);
});
