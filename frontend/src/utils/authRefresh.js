import { secureStorage, parseJwt } from './storage.js';

// Automatic session refresh. Access tokens are short-lived; when one is refused
// (HTTP 401) or about to expire, the stored refresh token is exchanged once for
// a new pair and the original request is retried. Concurrent callers share a
// single refresh (and, in browsers with Web Locks, so do several tabs), because
// the server rotates the refresh token and treats reuse of an old one as theft.

const REFRESH_PATH = '/api/token/refresh';
const LOCK_NAME = 'lighthouse-token-refresh';
const EXPIRY_MARGIN_MS = 30_000;

let inflight = null;
let sessionLostHandler = () => {};

// setSessionLostHandler registers what happens when the session cannot be
// recovered (the refresh token was refused): main.js clears the stored session
// and returns to the login page.
export function setSessionLostHandler(handler) {
  sessionLostHandler = typeof handler === 'function' ? handler : () => {};
}

export function notifySessionLost() {
  sessionLostHandler();
}

// isAuthRequest is true for the sign-in endpoints themselves, whose 401 means
// "wrong credentials", not "session expired".
export function isAuthRequest(path) {
  return path === '/api/token' || path.startsWith('/api/token/');
}

const defaultFetch = (...args) => globalThis.fetch(...args);

// accessTokenExpiresSoon reports whether a JWT is within marginMs of expiry. A
// value that is not a JWT never counts as expiring.
export function accessTokenExpiresSoon(token, now = Date.now(), marginMs = EXPIRY_MARGIN_MS) {
  const claims = parseJwt(token);
  return Number.isFinite(claims?.exp) && claims.exp * 1000 - now < marginMs;
}

export function hasRefreshToken() {
  return !!secureStorage.getItem('refresh_token');
}

// storeSessionTokens saves a token pair returned by the sign-in endpoints.
export function storeSessionTokens(data) {
  if (data?.access_token) secureStorage.setItem('token', data.access_token);
  if (data?.refresh_token) secureStorage.setItem('refresh_token', data.refresh_token);
}

// requestRefresh performs the exchange. It reports 'refreshed', 'rejected' (the
// server refused the refresh token: the session is over) or 'unavailable' (a
// network or server problem: keep the session and try again later).
async function requestRefresh(fetchImpl) {
  const refreshToken = secureStorage.getItem('refresh_token');
  if (!refreshToken) return 'rejected';
  let response;
  try {
    response = await fetchImpl(REFRESH_PATH, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-LightHouse-Client': 'web' },
      body: new URLSearchParams({ refresh_token: refreshToken }).toString(),
    });
  } catch {
    return 'unavailable';
  }
  if (response.ok) {
    const data = await response.json().catch(() => null);
    if (data?.access_token && data?.refresh_token) {
      storeSessionTokens(data);
      return 'refreshed';
    }
    return 'unavailable';
  }
  return response.status === 400 || response.status === 401 || response.status === 403 ? 'rejected' : 'unavailable';
}

// refreshSession exchanges the refresh token for a new pair. staleToken is the
// access token the caller used; if another tab already replaced it while this
// one waited for the lock, the stored one is simply reused.
export function refreshSession(staleToken, { fetchImpl = defaultFetch } = {}) {
  if (inflight) return inflight;
  const run = async () => {
    const current = secureStorage.getItem('token');
    if (staleToken && current && current !== staleToken) return 'refreshed';
    return requestRefresh(fetchImpl);
  };
  const locks = globalThis.navigator?.locks;
  const attempt = locks ? locks.request(LOCK_NAME, run) : run();
  inflight = Promise.resolve(attempt).finally(() => {
    inflight = null;
  });
  return inflight;
}

// waitForRefresh lets requests that start while a refresh is running queue up
// behind it, so they are sent with the new token instead of the old one.
export async function waitForRefresh() {
  if (inflight) await inflight.catch(() => {});
}

// endServerSession asks the server to end the current session (best effort), so
// a copied token stops working the moment the user signs out.
export async function endServerSession(fetchImpl = defaultFetch) {
  const token = secureStorage.getItem('token');
  if (!token) return;
  try {
    await fetchImpl('/api/user/logout', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-LightHouse-Client': 'web' },
    });
  } catch {
    // Signing out locally must not depend on the server being reachable.
  }
}
