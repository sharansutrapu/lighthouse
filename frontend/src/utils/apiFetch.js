import { reactive } from 'vue';
import { secureStorage, parseJwt } from './storage.js';
import {
  isAuthRequest,
  hasRefreshToken,
  refreshSession,
  waitForRefresh,
  accessTokenExpiresSoon,
  notifySessionLost,
} from './authRefresh.js';

export const apiStatus = reactive({});
const inventoryPaths = new Set(['/api/containers', '/api/images', '/api/volumes', '/api/networks']);
const latestRequests = new Map();
let requestSequence = 0;
let statusKey = null;

// sessionKey identifies the session behind a token, so refreshing the token
// (same session, new string) does not look like a different user signing in.
function sessionKey(token) {
  const claims = parseJwt(token);
  return claims?.sid ?? (claims?.id != null ? `user:${claims.id}` : token);
}

export function unavailableNodes(response) {
  try {
    const nodes = JSON.parse(response.headers.get('X-LightHouse-Unavailable-Nodes') || '[]');
    return Array.isArray(nodes) ? [...new Set(nodes.filter((node) => typeof node === 'string' && node.trim()))] : [];
  } catch {
    return [];
  }
}

export async function getAPIError(response, fallback = 'Request failed.') {
  try {
    const body = await response.clone().json();
    return typeof body?.error === 'string' && body.error ? body.error : fallback;
  } catch {
    return fallback;
  }
}

// Endpoints that re-check a credential the user typed (current password or a
// TOTP code) and answer a wrong one with HTTP 401. That 401 means "try again",
// not "the session expired", so it must not refresh, retry (the retry would
// count a second failed attempt against the rate limiter) or sign the user out.
const credentialChecks = [
  { method: 'POST', path: '/api/user/change-password' },
  { method: 'POST', path: '/api/user/mfa/enable' },
  { method: 'POST', path: '/api/user/mfa/disable' },
  { method: 'POST', path: '/api/tokens' },
];
const CREDENTIAL_ERROR_RE = /password is incorrect|invalid verification code/i;

// isCredentialRejection reports whether a 401 body from one of the credential
// checking endpoints is a wrong-password / wrong-code answer. Session failures
// (SESSION_REVOKED, SESSION_INVALIDATED, "Authentication required", ...) never
// match, so they still end the session.
export function isCredentialRejection(method, path, body) {
  const verb = String(method || 'GET').toUpperCase();
  if (!credentialChecks.some((c) => c.method === verb && c.path === path)) return false;
  if (!body || typeof body !== 'object' || typeof body.error !== 'string') return false;
  if (body.code === 'SESSION_REVOKED' || body.code === 'SESSION_INVALIDATED') return false;
  return CREDENTIAL_ERROR_RE.test(body.error);
}

async function isCredentialRejectionResponse(response, method, path) {
  if (!credentialChecks.some((c) => c.method === method && c.path === path)) return false;
  try {
    return isCredentialRejection(method, path, await response.clone().json());
  } catch {
    return false;
  }
}

// apiFetch wraps the native fetch() so every REST call automatically carries
// the X-LightHouse-Client header (required by the backend's client-access
// check) and the current session's Bearer token, without every call site
// having to repeat that boilerplate.
//
// It also keeps the session alive: a request refused with 401 triggers one
// refresh of the token pair (shared by every request in flight, which wait for
// it) and is then retried once. If the refresh token is refused too, the
// session is over and the registered handler signs the user out.
export async function apiFetch(input, init = {}) {
  const { noAuth = false, ...fetchInit } = init;
  const request = input instanceof Request ? input : null;
  const path = new URL(request?.url || input, globalThis.location?.origin || 'http://localhost').pathname;
  const skipAuth = noAuth || isAuthRequest(path);

  let proactiveOutcome = null;
  if (!skipAuth) {
    await waitForRefresh();
    const current = secureStorage.getItem('token');
    if (current && hasRefreshToken() && accessTokenExpiresSoon(current)) {
      proactiveOutcome = await refreshSession(current);
      if (proactiveOutcome === 'rejected') notifySessionLost();
    }
  }

  const headers = new Headers(request?.headers);
  new Headers(fetchInit.headers || {}).forEach((value, key) => headers.set(key, value));
  if (!headers.has("X-LightHouse-Client")) {
    headers.set("X-LightHouse-Client", "web");
  }
  
  let token = noAuth ? null : secureStorage.getItem('token');
  if (!noAuth && token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const sentAuth = headers.get("Authorization");
  const usesSessionAuth = !noAuth && (!sentAuth || (!!token && sentAuth === `Bearer ${token}`));
  
  const key = token ? sessionKey(token) : null;
  if (key !== statusKey) {
    for (const trackedPath of Object.keys(apiStatus)) delete apiStatus[trackedPath];
    statusKey = key;
  }
  const tracked = inventoryPaths.has(path) && (fetchInit.method || request?.method || 'GET').toUpperCase() === 'GET';
  const sequence = ++requestSequence;
  if (tracked) latestRequests.set(path, sequence);
  const isCurrent = () => tracked && latestRequests.get(path) === sequence && secureStorage.getItem('token') === token;
  const retryInput = request ? request.clone() : input;
  try {
    let response = await fetch(input, { ...fetchInit, headers });
    if (response.status === 401 && !skipAuth && usesSessionAuth && proactiveOutcome !== 'rejected') {
      const method = (fetchInit.method || request?.method || 'GET').toUpperCase();
      if (!(await isCredentialRejectionResponse(response, method, path))) {
        response = await recoverFromUnauthorized(response, token, headers, (retryHeaders) => fetch(retryInput, { ...fetchInit, headers: retryHeaders }));
        token = secureStorage.getItem('token');
      }
    }
    if (isCurrent()) {
      apiStatus[path] = {
        unavailableNodes: unavailableNodes(response),
        error: response.ok ? '' : `Inventory could not be refreshed (HTTP ${response.status}).`,
      };
    }
    return response;
  } catch (error) {
    if (isCurrent() && error.name !== 'AbortError') {
      apiStatus[path] = { unavailableNodes: [], error: 'Inventory could not be refreshed. The server is unreachable.' };
    }
    throw error;
  }
}

// recoverFromUnauthorized handles a 401 on a session request: refresh once and
// retry with the new token. 'unavailable' (network trouble) keeps the session
// and returns the original response; 'rejected' ends it.
async function recoverFromUnauthorized(response, token, headers, resend) {
  let outcome = 'rejected';
  if (token && hasRefreshToken()) outcome = await refreshSession(token);
  if (outcome === 'refreshed') {
    const retryHeaders = new Headers(headers);
    const sent = retryHeaders.get('Authorization');
    if (!sent || sent === `Bearer ${token}`) {
      retryHeaders.set('Authorization', `Bearer ${secureStorage.getItem('token')}`);
    }
    const retried = await resend(retryHeaders);
    if (retried.status === 401) notifySessionLost();
    return retried;
  }
  if (outcome === 'rejected') notifySessionLost();
  return response;
}
