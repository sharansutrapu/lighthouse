import { apiFetch } from '../../utils/apiFetch.js';

// api is the one call feature views use to talk to the backend. It sends the
// session token (via apiFetch), JSON-encodes a body, and always resolves to
// { ok, status, data, error } instead of throwing, so a view can render an
// error state without a try/catch around every request.
//
// A request that gets no answer within `timeoutMs` (default 5 minutes, 0 to
// disable) fails with a "timed out" error instead of spinning forever.
const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000;

// errorMessage picks the most useful text from an error response: the JSON
// `error` (app handlers) or `message` (framework errors), else a short
// plain-text body, else the bare status.
function errorMessage(data, text, status) {
  const pick = (v) => (typeof v === 'string' && v.trim() ? v.trim() : '');
  const fromJSON = data && typeof data === 'object' ? pick(data.error) || pick(data.message) : '';
  if (fromJSON) return fromJSON;
  const plain = data === null ? pick(text) : '';
  if (plain && plain.length <= 200 && !plain.startsWith('<')) return plain;
  return `Request failed (HTTP ${status})`;
}

export async function api(path, { method = 'GET', body, headers = {}, signal, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const init = { method, headers: { ...headers }, signal };
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const controller = new AbortController();
  let timedOut = false;
  const onAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener('abort', onAbort, { once: true });
  }
  const timer = timeoutMs > 0 ? setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs) : null;
  init.signal = controller.signal;
  try {
    const res = await apiFetch(path, init);
    let data = null;
    let text = '';
    if (res.status !== 204) {
      try {
        text = await res.text();
        data = text ? JSON.parse(text) : null;
      } catch {
        data = null;
      }
    }
    const error = res.ok ? '' : errorMessage(data, text, res.status);
    return { ok: res.ok, status: res.status, data, error };
  } catch (e) {
    if (timedOut) return { ok: false, status: 0, data: null, error: 'The request timed out.' };
    return { ok: false, status: 0, data: null, error: e?.name === 'AbortError' ? 'Cancelled' : 'The server is unreachable.' };
  } finally {
    if (timer) clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
  }
}
