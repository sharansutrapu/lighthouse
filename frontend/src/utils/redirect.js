// safeRedirectTarget accepts the `redirect` query value the router guard adds
// when it sends a signed-out visitor to /login. Only same-origin app paths are
// honoured, so a crafted link cannot bounce the user to another site after
// sign-in.
export function safeRedirectTarget(value, fallback = '/dashboard') {
  const raw = Array.isArray(value) ? value[0] : value;
  if (typeof raw !== 'string' || !raw.startsWith('/')) return fallback;
  if (raw.startsWith('//') || raw.includes('\\') || /[\u0000-\u001f]/.test(raw)) return fallback;
  const path = raw.split(/[?#]/)[0];
  if (path === '/login' || path === '/') return fallback;
  return raw;
}
