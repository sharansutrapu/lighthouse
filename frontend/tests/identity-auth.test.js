import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import {
  isAuthRequest,
  accessTokenExpiresSoon,
  hasRefreshToken,
  storeSessionTokens,
  refreshSession,
  waitForRefresh,
  endServerSession,
  setSessionLostHandler,
} from '../src/utils/authRefresh.js';
import { apiFetch, apiStatus } from '../src/utils/apiFetch.js';
import { secureStorage } from '../src/utils/storage.js';
import {
  PAT_SCOPES,
  PAT_EXPIRY_OPTIONS,
  MAX_ALLOWED_NETWORKS,
  scopesFromSelection,
  splitEntries,
  parseNetworks,
  parseDomains,
  expiryState,
  describeUserAgent,
  authMethodLabel,
  groupSecret,
  recoveryCodesText,
  buildMcpConfig,
  settingsToForm,
  formToSettings,
  mergeUserStatus,
} from '../src/features/identity/helpers.js';

function makeJwt(payload) {
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(payload)}.sig`;
}

const originalStorage = globalThis.localStorage;
const originalNavigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

function setNavigatorLocks(locks) {
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: locks ? { locks } : undefined,
  });
}

beforeEach(() => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  for (const path of Object.keys(apiStatus)) delete apiStatus[path];
  setSessionLostHandler(() => {});
});

afterEach(() => {
  if (originalStorage === undefined) delete globalThis.localStorage;
  else globalThis.localStorage = originalStorage;

  if (originalNavigatorDescriptor) Object.defineProperty(globalThis, 'navigator', originalNavigatorDescriptor);
  else delete globalThis.navigator;

  setSessionLostHandler(() => {});
});

// ── authRefresh.js ────────────────────────────────────────────────────────────

test('isAuthRequest identifies sign-in and token exchange endpoints only', () => {
  assert.equal(isAuthRequest('/api/token'), true);
  assert.equal(isAuthRequest('/api/token/mfa'), true);
  assert.equal(isAuthRequest('/api/token/refresh'), true);
  assert.equal(isAuthRequest('/api/token/exchange'), true);
  assert.equal(isAuthRequest('/api/tokens'), false);
  assert.equal(isAuthRequest('/api/tokens/123'), false);
  assert.equal(isAuthRequest('/api/containers'), false);
});

test('accessTokenExpiresSoon checks JWT exp against marginMs', () => {
  const now = 1_700_000_000_000;
  const expIn10s = makeJwt({ exp: Math.floor((now + 10_000) / 1000) });
  const expIn120s = makeJwt({ exp: Math.floor((now + 120_000) / 1000) });
  const expired = makeJwt({ exp: Math.floor((now - 5_000) / 1000) });
  const noExp = makeJwt({ id: 1 });

  assert.equal(accessTokenExpiresSoon(expIn10s, now, 30_000), true);
  assert.equal(accessTokenExpiresSoon(expired, now, 30_000), true);
  assert.equal(accessTokenExpiresSoon(expIn120s, now, 30_000), false);
  assert.equal(accessTokenExpiresSoon(expIn120s, now, 180_000), true);
  assert.equal(accessTokenExpiresSoon(noExp, now), false);
  assert.equal(accessTokenExpiresSoon('not-a-jwt', now), false);
  assert.equal(accessTokenExpiresSoon(null, now), false);
});

test('storeSessionTokens and hasRefreshToken persist tokens cleanly', () => {
  assert.equal(hasRefreshToken(), false);
  storeSessionTokens({ access_token: 'acc-1', refresh_token: 'ref-1' });
  assert.equal(secureStorage.getItem('token'), 'acc-1');
  assert.equal(secureStorage.getItem('refresh_token'), 'ref-1');
  assert.equal(hasRefreshToken(), true);

  storeSessionTokens(null);
  assert.equal(secureStorage.getItem('token'), 'acc-1');
});

test('refreshSession returns rejected immediately when refresh_token is missing', async () => {
  let called = 0;
  const outcome = await refreshSession('stale-tok', {
    fetchImpl: async () => {
      called += 1;
      return Response.json({});
    },
  });
  assert.equal(outcome, 'rejected');
  assert.equal(called, 0);
});

test('refreshSession returns refreshed and stores rotated tokens on 200', async () => {
  secureStorage.setItem('token', 'old-access');
  secureStorage.setItem('refresh_token', 'old-refresh');
  setNavigatorLocks(null);

  let seenUrl = '';
  let seenInit = null;
  const outcome = await refreshSession('old-access', {
    fetchImpl: async (url, init) => {
      seenUrl = url;
      seenInit = init;
      return Response.json({ access_token: 'new-access', refresh_token: 'new-refresh' });
    },
  });

  assert.equal(outcome, 'refreshed');
  assert.equal(seenUrl, '/api/token/refresh');
  assert.equal(seenInit.method, 'POST');
  assert.equal(seenInit.headers['X-LightHouse-Client'], 'web');
  assert.equal(seenInit.body, 'refresh_token=old-refresh');
  assert.equal(secureStorage.getItem('token'), 'new-access');
  assert.equal(secureStorage.getItem('refresh_token'), 'new-refresh');
});

test('refreshSession classifies HTTP 400/401/403 as rejected and 5xx/429/network as unavailable', async () => {
  setNavigatorLocks(null);
  for (const status of [400, 401, 403]) {
    secureStorage.setItem('token', 't');
    secureStorage.setItem('refresh_token', 'r');
    const res = await refreshSession('t', {
      fetchImpl: async () => new Response('', { status }),
    });
    assert.equal(res, 'rejected', `status ${status} must be rejected`);
  }

  for (const status of [429, 500, 502, 503]) {
    secureStorage.setItem('token', 't');
    secureStorage.setItem('refresh_token', 'r');
    const res = await refreshSession('t', {
      fetchImpl: async () => new Response('', { status }),
    });
    assert.equal(res, 'unavailable', `status ${status} must be unavailable`);
  }

  secureStorage.setItem('token', 't');
  secureStorage.setItem('refresh_token', 'r');
  assert.equal(
    await refreshSession('t', {
      fetchImpl: async () => { throw new TypeError('Failed to fetch'); },
    }),
    'unavailable',
  );

  secureStorage.setItem('token', 't');
  secureStorage.setItem('refresh_token', 'r');
  assert.equal(
    await refreshSession('t', {
      fetchImpl: async () => Response.json({ access_token: 'only-access' }),
    }),
    'unavailable',
  );
});

test('refreshSession deduplicates concurrent refreshes (single-flight) and waitForRefresh waits', async () => {
  secureStorage.setItem('token', 'stale-1');
  secureStorage.setItem('refresh_token', 'ref-1');
  setNavigatorLocks(null);

  let fetchCalls = 0;
  let releaseFetch;
  const fetchPromise = new Promise((resolve) => { releaseFetch = resolve; });

  const fetchImpl = async () => {
    fetchCalls += 1;
    await fetchPromise;
    return Response.json({ access_token: 'fresh-2', refresh_token: 'ref-2' });
  };

  const p1 = refreshSession('stale-1', { fetchImpl });
  const p2 = refreshSession('stale-1', { fetchImpl });

  let waiterResolved = false;
  const waiter = waitForRefresh().then(() => { waiterResolved = true; });

  await Promise.resolve();
  assert.equal(waiterResolved, false);

  releaseFetch();
  const [o1, o2] = await Promise.all([p1, p2]);
  await waiter;

  assert.equal(waiterResolved, true);
  assert.equal(fetchCalls, 1);
  assert.equal(o1, 'refreshed');
  assert.equal(o2, 'refreshed');
  assert.equal(secureStorage.getItem('token'), 'fresh-2');
});

test('refreshSession reuses already-rotated token from storage and uses navigator.locks when present', async () => {
  secureStorage.setItem('token', 'already-rotated-by-other-tab');
  secureStorage.setItem('refresh_token', 'ref-other');

  let lockName = '';
  let fetchCalls = 0;
  setNavigatorLocks({
    request: async (name, fn) => {
      lockName = name;
      return fn();
    },
  });

  const outcome = await refreshSession('older-token', {
    fetchImpl: async () => {
      fetchCalls += 1;
      return Response.json({});
    },
  });

  assert.equal(lockName, 'lighthouse-token-refresh');
  assert.equal(outcome, 'refreshed');
  assert.equal(fetchCalls, 0);
});

test('endServerSession posts to /api/user/logout when signed in and ignores failures', async () => {
  let calls = 0;
  await endServerSession(async () => {
    calls += 1;
    return new Response(null, { status: 204 });
  });
  assert.equal(calls, 0);

  secureStorage.setItem('token', 'tok-logout');
  let seen = null;
  await endServerSession(async (url, init) => {
    seen = { url, init };
    return new Response(null, { status: 204 });
  });
  assert.equal(seen.url, '/api/user/logout');
  assert.equal(seen.init.method, 'POST');
  assert.equal(seen.init.headers.Authorization, 'Bearer tok-logout');
  assert.equal(seen.init.headers['X-LightHouse-Client'], 'web');

  await endServerSession(async () => { throw new Error('offline'); });
});

// ── apiFetch.js ───────────────────────────────────────────────────────────────

test('apiFetch refreshes once on 401 and retries queued concurrent requests with the new token', async (context) => {
  const futureExp = Math.floor(Date.now() / 1000) + 3600;
  const oldTok = makeJwt({ sid: 's1', exp: futureExp });
  const newTok = makeJwt({ sid: 's1', exp: futureExp + 3600 });
  secureStorage.setItem('token', oldTok);
  secureStorage.setItem('refresh_token', 'ref-a');
  setNavigatorLocks(null);

  let refreshCount = 0;
  let sessionLostCalls = 0;
  setSessionLostHandler(() => { sessionLostCalls += 1; });

  const authHeadersSeen = [];
  context.mock.method(globalThis, 'fetch', async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    if (url === '/api/token/refresh') {
      refreshCount += 1;
      await new Promise((r) => setTimeout(r, 15));
      return Response.json({ access_token: newTok, refresh_token: 'ref-b' });
    }
    const auth = init.headers.get('Authorization');
    authHeadersSeen.push({ url, auth });
    if (auth === `Bearer ${oldTok}`) {
      return new Response('', { status: 401 });
    }
    return Response.json({ ok: true, url });
  });

  const [r1, r2] = await Promise.all([
    apiFetch('/api/containers'),
    apiFetch(new Request('http://localhost/api/images', { method: 'GET', headers: { 'X-Trace': '1' } })),
  ]);

  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal(refreshCount, 1);
  assert.equal(sessionLostCalls, 0);
  assert.equal(authHeadersSeen.filter((h) => h.auth === `Bearer ${newTok}`).length, 2);
});

test('apiFetch proactively refreshes an access token expiring within 30 seconds', async (context) => {
  const soonTok = makeJwt({ sid: 's2', exp: Math.floor((Date.now() + 5_000) / 1000) });
  const freshTok = makeJwt({ sid: 's2', exp: Math.floor((Date.now() + 3600_000) / 1000) });
  secureStorage.setItem('token', soonTok);
  secureStorage.setItem('refresh_token', 'ref-pro');
  setNavigatorLocks(null);

  const calls = [];
  context.mock.method(globalThis, 'fetch', async (input, init) => {
    calls.push({ url: input, auth: init.headers instanceof Headers ? init.headers.get('Authorization') : undefined });
    if (input === '/api/token/refresh') {
      return Response.json({ access_token: freshTok, refresh_token: 'ref-pro-2' });
    }
    return Response.json({ ok: true });
  });

  const res = await apiFetch('/api/user/me');
  assert.equal(res.status, 200);
  assert.deepEqual(calls.map((c) => c.url), ['/api/token/refresh', '/api/user/me']);
  assert.equal(calls[1].auth, `Bearer ${freshTok}`);
});

test('apiFetch calls sessionLostHandler when refresh is rejected or retried request still returns 401', async (context) => {
  const validExp = Math.floor(Date.now() / 1000) + 3600;
  const oldTok = makeJwt({ sid: 's3', exp: validExp });
  const newTok = makeJwt({ sid: 's3', exp: validExp });
  setNavigatorLocks(null);

  let sessionLost = 0;
  setSessionLostHandler(() => { sessionLost += 1; });

  // Case 1: refresh rejected (401)
  secureStorage.setItem('token', oldTok);
  secureStorage.setItem('refresh_token', 'bad-refresh');
  context.mock.method(globalThis, 'fetch', async (input) => {
    if (input === '/api/token/refresh') return new Response('', { status: 401 });
    return new Response('', { status: 401 });
  });

  const rejectedRes = await apiFetch('/api/containers');
  assert.equal(rejectedRes.status, 401);
  assert.equal(sessionLost, 1);

  // Case 2: refresh succeeds, but retried request still gets 401
  secureStorage.setItem('token', oldTok);
  secureStorage.setItem('refresh_token', 'good-refresh');
  context.mock.method(globalThis, 'fetch', async (input) => {
    if (input === '/api/token/refresh') return Response.json({ access_token: newTok, refresh_token: 'ref-2' });
    return new Response('', { status: 401 });
  });

  const still401 = await apiFetch('/api/containers');
  assert.equal(still401.status, 401);
  assert.equal(sessionLost, 2);
});

test('apiFetch does not trigger sessionLostHandler when refresh is unavailable (503)', async (context) => {
  const tok = makeJwt({ sid: 's4', exp: Math.floor(Date.now() / 1000) + 3600 });
  secureStorage.setItem('token', tok);
  secureStorage.setItem('refresh_token', 'ref-4');
  setNavigatorLocks(null);

  let sessionLost = 0;
  setSessionLostHandler(() => { sessionLost += 1; });

  context.mock.method(globalThis, 'fetch', async (input) => {
    if (input === '/api/token/refresh') return new Response('', { status: 503 });
    return new Response('', { status: 401 });
  });

  const res = await apiFetch('/api/containers');
  assert.equal(res.status, 401);
  assert.equal(sessionLost, 0);
});

test('apiFetch skips refresh and sessionLostHandler for auth endpoints, noAuth requests, and explicit PAT headers', async (context) => {
  const expiredTok = makeJwt({ sid: 's5', exp: Math.floor((Date.now() - 10_000) / 1000) });
  secureStorage.setItem('token', expiredTok);
  secureStorage.setItem('refresh_token', 'ref-5');
  setNavigatorLocks(null);

  let sessionLost = 0;
  setSessionLostHandler(() => { sessionLost += 1; });

  const seen = [];
  context.mock.method(globalThis, 'fetch', async (input, init) => {
    seen.push({ url: input, auth: init.headers.get('Authorization'), hasNoAuthKey: 'noAuth' in init });
    return new Response('', { status: 401 });
  });

  await apiFetch('/api/token', { method: 'POST', body: 'x=1' });
  await apiFetch('/api/auth/providers', { noAuth: true });
  await apiFetch('/api/containers', { headers: { Authorization: 'Bearer lh_pat_1234' } });

  assert.equal(sessionLost, 0);
  assert.equal(seen.some((s) => s.url === '/api/token/refresh'), false);
  assert.equal(seen[1].auth, null);
  assert.equal(seen[1].hasNoAuthKey, false);
  assert.equal(seen[2].auth, 'Bearer lh_pat_1234');
});

// ── features/identity/helpers.js ──────────────────────────────────────────────

test('PAT scope, expiry, and network allow-list helpers validate and format inputs', () => {
  assert.deepEqual(PAT_SCOPES.map((s) => s.id), ['read', 'write', 'exec']);
  assert.ok(PAT_EXPIRY_OPTIONS.some((o) => o.days === 90));

  assert.deepEqual(scopesFromSelection({ read: false, write: true, exec: false }), ['read', 'write']);
  assert.deepEqual(scopesFromSelection({ write: true, exec: true }), ['read', 'write', 'exec']);
  assert.deepEqual(scopesFromSelection({}), ['read']);

  assert.deepEqual(splitEntries('a, b\nc;a  d'), ['a', 'b', 'c', 'd']);
  assert.deepEqual(parseDomains(' Example.COM, corp.local\nexample.com '), ['example.com', 'corp.local']);

  const okNets = parseNetworks('10.0.0.0/8\n203.0.113.7, 2001:db8::/32');
  assert.deepEqual(okNets, { entries: ['10.0.0.0/8', '203.0.113.7', '2001:db8::/32'], errors: [] });

  assert.ok(parseNetworks('0.0.0.0/0').errors[0].includes('allow every address'));
  assert.ok(parseNetworks('not-an-ip!').errors[0].includes('not an IP address'));
  const tooMany = Array.from({ length: MAX_ALLOWED_NETWORKS + 1 }, (_, i) => `10.0.0.${i}`).join('\n');
  assert.ok(parseNetworks(tooMany).errors[0].includes(`At most ${MAX_ALLOWED_NETWORKS}`));
});

test('expiryState reports token lifetime buckets accurately', () => {
  const now = Date.parse('2026-06-01T00:00:00Z');
  assert.deepEqual(expiryState({ expires_at: null }, now), { label: 'Never expires', level: 'warning' });
  assert.deepEqual(expiryState({ expires_at: 'bad-date' }, now), { label: '', level: 'dim' });
  assert.deepEqual(expiryState({ expires_at: '2026-05-31T23:59:59Z' }, now), { label: 'Expired', level: 'error' });
  assert.deepEqual(expiryState({ expires_at: '2026-06-01T12:00:00Z' }, now), { label: 'Expires within a day', level: 'warning' });
  assert.deepEqual(expiryState({ expires_at: '2026-06-05T00:00:00Z' }, now), { label: 'Expires in 4 days', level: 'warning' });
  assert.deepEqual(expiryState({ expires_at: '2026-07-01T00:00:00Z' }, now), { label: 'Expires in 30 days', level: 'success' });
});

test('session, MFA, and MCP formatting helpers render expected output', () => {
  assert.equal(describeUserAgent(''), 'Unknown device');
  assert.equal(describeUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36'), 'Chrome on Windows');
  assert.equal(describeUserAgent('Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Firefox/125.0'), 'Firefox on Linux');
  assert.equal(describeUserAgent('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Edg/120.0'), 'Edge on macOS');
  assert.equal(describeUserAgent('curl/8.4.0'), 'curl');
  assert.equal(describeUserAgent('CustomAgent/1.0'), 'CustomAgent/1.0');

  assert.equal(authMethodLabel('pwd'), 'Password');
  assert.equal(authMethodLabel('mfa'), 'Password + 2FA');
  assert.equal(authMethodLabel('oidc'), 'Single sign-on');
  assert.equal(authMethodLabel('other'), 'Unknown');

  assert.equal(groupSecret('ABCD EFGH IJKL'), 'ABCD EFGH IJKL');
  assert.equal(groupSecret('JBSWY3DPEHPK3PXP'), 'JBSW Y3DP EHPK 3PXP');

  const txt = recoveryCodesText(['AAAA-BBBB', 'CCCC-DDDD'], 'alice', new Date('2026-06-01T00:00:00Z'));
  assert.match(txt, /alice/);
  assert.match(txt, /Created 2026-06-01/);
  assert.match(txt, /AAAA-BBBB\nCCCC-DDDD/);

  const mcp = JSON.parse(buildMcpConfig('https://lh.example.com', 'lh_pat_abc'));
  const server = mcp.mcpServers['lighthouse-mcp'];
  assert.deepEqual(server.args, [
    '-y',
    'mcp-remote',
    'https://lh.example.com/api/mcp/sse',
    '--transport',
    'sse-only',
    '--header',
    'Authorization:${AUTH_HEADER}',
  ]);
  assert.deepEqual(server.env, { AUTH_HEADER: 'Bearer lh_pat_abc' });
  assert.ok(buildMcpConfig('https://lh.example.com').includes('<YOUR_TOKEN>'));
});

test('settingsToForm, formToSettings, and mergeUserStatus round-trip and normalize identity config', () => {
  const form = settingsToForm({
    require_mfa_for_admins: true,
    local_login_disabled: false,
    public_url: 'https://lh.example.com',
    oidc: {
      enabled: true,
      name: 'Okta',
      issuer: 'https://okta.example.com',
      client_id: 'cid-1',
      has_client_secret: true,
      scopes: 'openid email profile groups',
      groups_claim: 'groups',
      allowed_email_domains: ['Example.COM', 'corp.org'],
      auto_provision: true,
      default_role_template: 4,
      group_team_map: [{ group: 'admins', team_id: 2 }],
    },
  });

  assert.equal(form.requireMfaForAdmins, true);
  assert.equal(form.oidc.hasClientSecret, true);
  assert.equal(form.oidc.clientSecret, '');
  assert.equal(form.oidc.defaultRoleTemplate, '4');
  assert.deepEqual(form.oidc.groupTeamMap, [{ group: 'admins', teamId: '2' }]);

  form.oidc.groupTeamMap.push({ group: '   ', teamId: '5' });
  form.oidc.clientSecret = 'new-secret';
  const payload = formToSettings(form);
  assert.equal(payload.oidc.client_secret, 'new-secret');
  assert.deepEqual(payload.oidc.group_team_map, [{ group: 'admins', team_id: 2 }]);
  assert.deepEqual(payload.oidc.allowed_email_domains, ['example.com', 'corp.org']);

  form.oidc.clearClientSecret = true;
  assert.equal(formToSettings(form).oidc.clear_client_secret, true);
  assert.equal('client_secret' in formToSettings(form).oidc, false);

  form.localLoginDisabled = true;
  form.oidc.enabled = false;
  assert.equal(formToSettings(form).local_login_disabled, false);

  const merged = mergeUserStatus(
    [{ id: 1, username: 'admin' }, { id: 2, username: 'bob' }],
    [{ id: 1, mfa_enabled: true, active_sessions: 2, has_password: true, sso_linked: false, locked_until: null }],
  );
  assert.equal(merged[0].identity.mfa_enabled, true);
  assert.equal(merged[0].identity.active_sessions, 2);
  assert.deepEqual(merged[1].identity, {
    mfa_enabled: false,
    active_sessions: 0,
    has_password: true,
    sso_linked: false,
    locked_until: null,
  });
});
