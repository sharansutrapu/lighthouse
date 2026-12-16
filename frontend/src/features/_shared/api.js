import { apiFetch } from '../../utils/apiFetch.js';

// api is the one call feature views use to talk to the backend. It sends the
// session token (via apiFetch), JSON-encodes a body, and always resolves to
// { ok, status, data, error } instead of throwing, so a view can render an
// error state without a try/catch around every request.
export async function api(path, { method = 'GET', body, headers = {}, signal } = {}) {
  const init = { method, headers: { ...headers }, signal };
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  try {
    const res = await apiFetch(path, init);
    let data = null;
    if (res.status !== 204) {
      try {
        data = await res.clone().json();
      } catch {
        data = null;
      }
    }
    const error = res.ok ? '' : (data && typeof data.error === 'string' && data.error) || `Request failed (HTTP ${res.status})`;
    return { ok: res.ok, status: res.status, data, error };
  } catch (e) {
    return { ok: false, status: 0, data: null, error: e?.name === 'AbortError' ? 'Cancelled' : 'The server is unreachable.' };
  }
}
