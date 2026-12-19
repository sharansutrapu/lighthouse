// Pure helpers for the audit, shell-session replay, and access-review UI.
// Kept free of Vite/DOM imports so `node --test` can execute them directly.

export const AUDIT_CATEGORIES = [
  'auth',
  'access',
  'container',
  'stack',
  'gitops',
  'settings',
  'alerts',
  'shell',
  'files',
  'backup',
  'system',
];

export const AUDIT_ACTOR_TYPES = [
  'user',
  'pat',
  'agent',
  'automation',
  'schedule',
  'system',
  'spoke',
];

export const AUDIT_STATUSES = [
  'Success',
  'Failed',
  'Denied',
  'Forbidden',
  'Error',
];

/**
 * Case-insensitive status classifier (fixes B-09 where "Success" was treated as error).
 * Returns 'is-success' | 'is-warning' | 'is-error'.
 */
export function formatAuditStatusClass(status) {
  const s = String(status || '').trim().toLowerCase();
  if (s === 'success' || s === 'succeeded' || s === 'ok') {
    return 'is-success';
  }
  if (s === 'started' || s === 'pending' || s === 'detected' || s === 'rollback') {
    return 'is-warning';
  }
  return 'is-error';
}

/**
 * Builds query string parameters for GET /api/admin/audit and /api/admin/audit/export.
 */
export function buildAuditQueryParams(filters = {}) {
  const params = new URLSearchParams();
  if (filters.paginated !== false) {
    params.set('paginated', 'true');
  }
  const map = {
    q: filters.q,
    user: filters.user,
    action: filters.action,
    category: filters.category,
    resource: filters.resource,
    status: filters.status,
    actor_type: filters.actorType,
    from: filters.from,
    to: filters.to,
    limit: filters.limit,
    cursor: filters.cursor,
  };
  for (const [key, val] of Object.entries(map)) {
    if (val !== undefined && val !== null && String(val).trim() !== '') {
      params.set(key, String(val).trim());
    }
  }
  return params;
}

/**
 * Neutralizes spreadsheet formula injection in CSV cells and quotes RFC-4180 fields.
 */
export function escapeCsvCell(value) {
  let s = value === null || value === undefined ? '' : String(value);
  const trimmed = s.replace(/^ +/, '');
  if (
    trimmed.length > 0 &&
    (trimmed[0] === '=' ||
      trimmed[0] === '+' ||
      trimmed[0] === '-' ||
      trimmed[0] === '@' ||
      trimmed[0] === '\t' ||
      trimmed[0] === '\r')
  ) {
    s = `'${s}`;
  } else if (
    s.length > 0 &&
    (s[0] === '=' || s[0] === '+' || s[0] === '-' || s[0] === '@' || s[0] === '\t' || s[0] === '\r')
  ) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

const MAX_TERMINAL_SIZE = 1000;

function terminalSize(value, fallback) {
  const n = Math.floor(Number(value));
  return n > 0 ? Math.min(n, MAX_TERMINAL_SIZE) : fallback;
}

/**
 * Parses an asciicast v2 NDJSON recording into header metadata + timed events.
 * Terminal sizes are capped so a hostile recording cannot allocate a huge screen.
 */
export function parseAsciicast(rawText) {
  const lines = String(rawText || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    return { header: { version: 2, width: 80, height: 24 }, events: [], duration: 0 };
  }

  let header = { version: 2, width: 80, height: 24 };
  let startIdx = 0;
  try {
    const first = JSON.parse(lines[0]);
    if (first && typeof first === 'object' && !Array.isArray(first)) {
      header = {
        version: Number(first.version) || 2,
        width: terminalSize(first.width, 80),
        height: terminalSize(first.height, 24),
        timestamp: first.timestamp || 0,
        title: first.title || '',
        env: first.env || {},
      };
      startIdx = 1;
    }
  } catch {
    // Ignore malformed header line and fall back to defaults.
  }

  const events = [];
  let maxTime = 0;
  for (let i = startIdx; i < lines.length; i += 1) {
    try {
      const parsed = JSON.parse(lines[i]);
      if (!Array.isArray(parsed) || parsed.length < 3) continue;
      const time = Number(parsed[0]);
      const code = String(parsed[1]);
      const data = String(parsed[2]);
      if (!Number.isFinite(time) || time < 0) continue;
      let cols = null;
      let rows = null;
      if (code === 'r') {
        const m = /^(\d+)x(\d+)$/.exec(data);
        if (m) {
          const c = Number(m[1]);
          const r = Number(m[2]);
          if (c > 0 && r > 0 && c <= MAX_TERMINAL_SIZE && r <= MAX_TERMINAL_SIZE) {
            cols = c;
            rows = r;
          }
        }
      }
      events.push({ time, code, data, cols, rows });
      if (time > maxTime) maxTime = time;
    } catch {
      // Skip corrupt trailing/partial lines cleanly.
    }
  }

  events.sort((a, b) => a.time - b.time);
  return { header, events, duration: maxTime };
}

/**
 * Binary search returning how many events have timestamp <= targetTime.
 */
export function computeReplayFrameIndex(events, targetTime) {
  if (!Array.isArray(events) || events.length === 0) return 0;
  let lo = 0;
  let hi = events.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (events[mid].time <= targetTime) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/**
 * Formats seconds as mm:ss.t for the asciicast player scrubber.
 */
export function formatReplayTime(seconds) {
  const s = Number.isFinite(seconds) && seconds > 0 ? seconds : 0;
  const mins = Math.floor(s / 60);
  const secs = Math.floor(s % 60);
  const tenths = Math.floor((s * 10) % 10);
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}.${tenths}`;
}

/**
 * Summarizes an access-review diff response into compact badge counts.
 */
export function summarizeAccessDiff(diff) {
  if (!diff) {
    return { added: 0, removed: 0, changed: 0, totalChanges: 0 };
  }
  const added = Array.isArray(diff.added_users) ? diff.added_users.length : 0;
  const removed = Array.isArray(diff.removed_users) ? diff.removed_users.length : 0;
  const changed = Array.isArray(diff.changed_users) ? diff.changed_users.length : 0;
  return { added, removed, changed, totalChanges: added + removed + changed };
}
