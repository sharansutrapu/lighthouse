// Small, dependency-free formatting helpers shared by feature views.

// timeAgo renders an ISO timestamp (or Date) relative to `now`: "just now",
// "5m ago", "3h ago", "2d ago". Unparseable input yields an empty string.
export function timeAgo(value, now = Date.now()) {
  const t = value instanceof Date ? value.getTime() : Date.parse(value);
  if (Number.isNaN(t)) return '';
  const seconds = Math.round((now - t) / 1000);
  // A few seconds of clock skew between server and browser is not "the future".
  if (seconds < -60) return 'in the future';
  if (seconds < 45) return 'just now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

// formatDuration turns milliseconds into "850 ms", "4.2 s" or "3m 05s".
export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '';
  if (ms < 999.5) return `${Math.round(ms)} ms`;
  if (ms < 59950) return `${(ms / 1000).toFixed(1)} s`;
  const total = Math.round(ms / 1000);
  return `${Math.floor(total / 60)}m ${String(total % 60).padStart(2, '0')}s`;
}

// severityClass maps a finding/risk level to the app's existing badge classes.
export function severityClass(level) {
  switch (level) {
    case 'block':
    case 'blocked':
    case 'critical':
    case 'high':
    case 'failed':
    case 'denied':
    case 'error':
      return 'badge-error';
    case 'warn':
    case 'warning':
    case 'medium':
      return 'badge-warning';
    case 'ok':
    case 'success':
    case 'succeeded':
    case 'low':
      return 'badge-success';
    default:
      return 'badge-dim';
  }
}

// plural returns "1 item" / "3 items".
export function plural(n, singular, pluralForm = `${singular}s`) {
  return `${n} ${n === 1 ? singular : pluralForm}`;
}
