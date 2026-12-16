// Pure helpers behind the Attention Inbox UI. They have no Vue or browser
// imports so they can be unit-tested with `node --test`.

import { timeAgo } from '../_shared/format.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_LABELS = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

// normalizeSeverity folds anything unexpected into "info" so a malformed item
// still lands in a group instead of vanishing.
export function normalizeSeverity(severity) {
  return SEVERITIES.includes(severity) ? severity : 'info';
}

// severityRank is 5 for critical down to 1 for info; unknown values rank 0.
export function severityRank(severity) {
  const i = SEVERITIES.indexOf(severity);
  return i === -1 ? 0 : SEVERITIES.length - i;
}

// inboxSeverityClass maps a severity to the app's badge classes. Unlike the
// shared severityClass, "low" is not green: a low-severity item still needs a
// look, it is just not urgent.
export function inboxSeverityClass(severity) {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'badge-error';
    case 'medium':
      return 'badge-warning';
    default:
      return 'badge-dim';
  }
}

const STATUS_ORDER = { open: 0, acked: 1, snoozed: 2, resolved: 3 };

function timeOf(value) {
  const t = Date.parse(value);
  return Number.isNaN(t) ? 0 : t;
}

// compareItems orders by severity, then open before acknowledged, then the most
// recently seen first, then newest id: the order the server uses plus a
// deterministic tie-break, so a list never reshuffles between refreshes.
export function compareItems(a, b) {
  return (
    severityRank(b.severity) - severityRank(a.severity) ||
    (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9) ||
    timeOf(b.last_seen) - timeOf(a.last_seen) ||
    (b.id ?? 0) - (a.id ?? 0)
  );
}

export function sortItems(items) {
  return [...(items || [])].sort(compareItems);
}

// groupBySeverity returns the non-empty severity groups, most urgent first.
export function groupBySeverity(items) {
  const sorted = sortItems(items);
  return SEVERITIES.map((severity) => ({
    severity,
    label: SEVERITY_LABELS[severity],
    items: sorted.filter((item) => normalizeSeverity(item.severity) === severity),
  })).filter((group) => group.items.length > 0);
}

// ─── tabs ────────────────────────────────────────────────────────────────────

// The Open tab also lists acknowledged items (dimmed): acknowledging means "I
// have seen this", not "hide it". Only open items count towards the badge.
export const TABS = [
  { id: 'open', label: 'Open', statuses: 'open,acked' },
  { id: 'snoozed', label: 'Snoozed', statuses: 'snoozed' },
  { id: 'resolved', label: 'Resolved', statuses: 'resolved' },
];

export function tabById(id) {
  return TABS.find((t) => t.id === id) || TABS[0];
}

export const PAGE_SIZE = 200;

export function listPath(tabId, beforeId) {
  const params = new URLSearchParams({ status: tabById(tabId).statuses, limit: String(PAGE_SIZE) });
  if (beforeId) params.set('before_id', String(beforeId));
  return `/api/attention?${params.toString()}`;
}

// ─── snooze ──────────────────────────────────────────────────────────────────

export const MAX_SNOOZE_MINUTES = 30 * 24 * 60;

export const SNOOZE_OPTIONS = [
  { id: '1h', label: '1 hour', minutes: 60 },
  { id: '4h', label: '4 hours', minutes: 240 },
  { id: '24h', label: '24 hours', minutes: 1440 },
  { id: '7d', label: '7 days', minutes: 10080 },
];

// snoozeMinutes returns the minutes for an option id, or null for anything else.
export function snoozeMinutes(optionId) {
  const option = SNOOZE_OPTIONS.find((o) => o.id === optionId);
  return option ? option.minutes : null;
}

export function snoozeLabel(optionId) {
  const option = SNOOZE_OPTIONS.find((o) => o.id === optionId);
  return option ? option.label : '';
}

// snoozeUntil is when a snooze of `minutes` started at `now` ends (ms since the
// epoch), or null when the duration is not one the server accepts.
export function snoozeUntil(minutes, now = Date.now()) {
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_SNOOZE_MINUTES) return null;
  return now + minutes * 60_000;
}

// snoozeRequestBody builds the POST body for a snooze option.
export function snoozeRequestBody(optionId) {
  const minutes = snoozeMinutes(optionId);
  return minutes === null ? null : { minutes };
}

// timeUntil renders a future timestamp: "in 3h", "in 2d", "ended" once past.
export function timeUntil(value, now = Date.now()) {
  const t = Date.parse(value);
  if (Number.isNaN(t)) return '';
  const seconds = Math.round((t - now) / 1000);
  if (seconds <= 0) return 'ended';
  if (seconds < 60) return 'in under a minute';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `in ${minutes}m`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `in ${hours}h`;
  return `in ${Math.round(hours / 24)}d`;
}

// ─── badge and counts ────────────────────────────────────────────────────────

function count(value) {
  return Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
}

// badgeCount is the number of open critical and high items in a summary.
export function badgeCount(summary) {
  const by = summary?.by_severity;
  return by ? count(by.critical) + count(by.high) : 0;
}

// badgeLabel is what the sidebar shows: nothing for zero, "99+" for a flood.
export function badgeLabel(n) {
  if (!n || n < 1) return null;
  return n > 99 ? '99+' : String(n);
}

export function inboxBadge(summary) {
  return badgeLabel(badgeCount(summary));
}

// severityCounts lists the counts of a summary, most urgent severity first.
export function severityCounts(summary) {
  const by = summary?.by_severity || {};
  return SEVERITIES.map((severity) => ({ severity, label: SEVERITY_LABELS[severity], count: count(by[severity]) }));
}

export function openTotal(summary) {
  return count(summary?.open_total);
}

// ─── item display ────────────────────────────────────────────────────────────

const HIDDEN_EVIDENCE = new Set(['container', 'node']); // already shown as chips

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

export function evidenceLabel(key) {
  const text = String(key).replace(/_/g, ' ').trim();
  return text ? text[0].toUpperCase() + text.slice(1) : '';
}

// evidenceEntries turns an item's evidence object into rows for a definition
// list. Values stay plain text; timestamps become "5m ago" with the exact time
// as a tooltip.
export function evidenceEntries(evidence, now = Date.now()) {
  if (!evidence || typeof evidence !== 'object') return [];
  return Object.keys(evidence)
    .filter((key) => !HIDDEN_EVIDENCE.has(key))
    .sort()
    .map((key) => {
      const raw = evidence[key];
      if (typeof raw === 'string' && ISO_TIME.test(raw)) {
        return { key, label: evidenceLabel(key), value: timeAgo(raw, now) || raw, title: raw };
      }
      let value;
      if (raw === true) value = 'Yes';
      else if (raw === false) value = 'No';
      else if (raw === null || raw === undefined) value = '—';
      else if (typeof raw === 'object') value = JSON.stringify(raw);
      else value = String(raw);
      return { key, label: evidenceLabel(key), value, title: null };
    });
}

// subjectLabel names what an item is about: "container web", "node edge-1".
export function subjectLabel(item) {
  const kind = item?.subject_kind || '';
  const subject = item?.subject || '';
  if (kind && subject) return `${kind} ${subject}`;
  return subject || kind || '';
}

export function seenSummary(item, now = Date.now()) {
  const times = Number.isFinite(item?.occurrences) ? item.occurrences : 1;
  const parts = [`Seen ${times} ${times === 1 ? 'time' : 'times'}`];
  const first = timeAgo(item?.first_seen, now);
  const last = timeAgo(item?.last_seen, now);
  if (first) parts.push(`first ${first}`);
  if (last) parts.push(`last ${last}`);
  return parts.join(' · ');
}

// ─── actions ─────────────────────────────────────────────────────────────────

// isInternalPath accepts only in-app paths, so an action link can never leave
// the app or run script even if the server sent something odd.
export function isInternalPath(url) {
  return typeof url === 'string' && url.startsWith('/') && !url.startsWith('//') && !/[\\\s]/.test(url);
}

export function actionKind(action) {
  if (action?.op_id) return 'operation';
  if (isInternalPath(action?.url)) return 'link';
  return null;
}

// usableActions drops actions the UI cannot offer safely.
export function usableActions(item) {
  return (item?.actions || []).filter((a) => a?.label && actionKind(a));
}

// operationRunPath and operationBody describe the call that runs an action
// through the audited operation pipeline.
export function operationRunPath(action) {
  return `/api/operations/${encodeURIComponent(action.op_id)}/run`;
}

export function operationBody(action, { dryRun, force = false }) {
  return { params: { ...(action.params || {}) }, dry_run: !!dryRun, force: !!force };
}

// summarizeRun turns the operation endpoint's answer into what the dialog shows.
export function summarizeRun(res) {
  const report = res?.data && res.data.run ? res.data : null;
  if (!report) {
    return { status: 'failed', message: res?.error || 'The request failed.', findings: [], canForce: false, plan: '' };
  }
  const findings = Array.isArray(report.findings) ? report.findings : [];
  return {
    status: report.run.status,
    message: report.plan || report.run.message || report.result?.message || '',
    plan: report.plan || '',
    findings,
    canForce: report.run.status === 'blocked' && findings.some((f) => f.overridable),
  };
}

// ─── polling ─────────────────────────────────────────────────────────────────

// createPoller runs `task` now and then every `intervalMs`, but only while the
// page is visible. Hiding the page stops the timer; showing it again refreshes
// at once. Timers and the visibility check are injected so this is testable.
export function createPoller({ task, intervalMs = 30_000, isVisible = () => true, setTimer = setTimeout, clearTimer = clearTimeout }) {
  let timer = null;
  let running = false;
  let inFlight = false;

  const stopTimer = () => {
    if (timer !== null) clearTimer(timer);
    timer = null;
  };

  const schedule = () => {
    if (!running || !isVisible()) return;
    timer = setTimer(tick, intervalMs);
    if (timer && typeof timer.unref === 'function') timer.unref();
  };

  async function tick() {
    timer = null;
    if (!running || !isVisible() || inFlight) return;
    inFlight = true;
    try {
      await task();
    } catch {
      // a failed refresh must not end the polling
    } finally {
      inFlight = false;
    }
    schedule();
  }

  return {
    start() {
      if (running) return;
      running = true;
      if (isVisible()) tick();
    },
    stop() {
      running = false;
      stopTimer();
    },
    visibilityChanged() {
      if (!running) return;
      if (isVisible()) {
        if (timer === null && !inFlight) tick();
      } else {
        stopTimer();
      }
    },
    get running() {
      return running;
    },
  };
}
