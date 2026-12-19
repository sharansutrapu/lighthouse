// Pure helpers behind the crash-report pages. Nothing here touches the DOM, the
// router or the network, so everything can be unit-tested with `node --test`.
import { severityClass, formatDuration, timeAgo } from '../_shared/format.js';

export const REASON_LABELS = {
  oom: 'Out of memory',
  exit_nonzero: 'Crashed',
  unhealthy: 'Unhealthy',
};

export const REASON_FILTERS = [
  { value: 'all', label: 'All reasons' },
  { value: 'oom', label: REASON_LABELS.oom },
  { value: 'exit_nonzero', label: REASON_LABELS.exit_nonzero },
  { value: 'unhealthy', label: REASON_LABELS.unhealthy },
];

// A container that crashed this many times within ten minutes is in a crash
// loop (the backend raises its attention item as critical from here on).
export const LOOP_THRESHOLD = 3;

export function reasonLabel(reason) {
  return REASON_LABELS[reason] || 'Crashed';
}

// reasonSeverity mirrors the attention item the backend raises: critical for a
// crash loop or an out-of-memory kill, high for any other crash, medium when the
// container stopped while failing its health check.
export function reasonSeverity(report) {
  if (!report) return 'info';
  if ((report.loop_count || 0) >= LOOP_THRESHOLD || report.oom_killed || report.reason === 'oom') return 'critical';
  if (report.reason === 'unhealthy') return 'medium';
  return 'high';
}

// severityBadge maps a report onto the app's existing badge classes.
export function severityBadge(report) {
  return severityClass(reasonSeverity(report));
}

// exitLabel describes how the process ended: "Exit 137 (SIGKILL)", "Exit 1" or
// "Did not exit" when the container survived (the exit code is -1).
export function exitLabel(report) {
  if (!report || report.exit_code === undefined || report.exit_code === null) return 'Unknown';
  if (report.exit_code < 0) return 'Did not exit';
  return report.signal ? `Exit ${report.exit_code} (${report.signal})` : `Exit ${report.exit_code}`;
}

// loopBadge returns the badge shown for repeated crashes, or null for a one-off.
export function loopBadge(report) {
  const n = report?.loop_count || 0;
  if (n < 2) return null;
  return { text: `${n}× in 10 min`, level: n >= LOOP_THRESHOLD ? 'critical' : 'medium' };
}

// formatBytes renders a byte count as "256 MiB"; zero and junk become "—".
export function formatBytes(n) {
  if (!Number.isFinite(n) || n <= 0) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = n;
  let i = 0;
  // 1023.5 and up would otherwise render as "1024 KiB".
  while (value >= 1023.5 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  const text = value >= 100 || i === 0 ? Math.round(value).toString() : value.toFixed(1);
  return `${text} ${units[i]}`;
}

// formatUptime renders a number of seconds ("12m 03s"); null means unknown.
export function formatUptime(seconds) {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) return '—';
  return formatDuration(seconds * 1000);
}

// memoryUse describes the last memory reading against the limit.
export function memoryUse(report) {
  const used = report?.last_memory || 0;
  const limit = report?.memory_limit || 0;
  if (!used && !limit) return { text: '—', percent: null };
  if (!limit) return { text: `${formatBytes(used)} (no limit)`, percent: null };
  const percent = used ? Math.min(100, Math.round((used / limit) * 100)) : null;
  return { text: `${formatBytes(used)} of ${formatBytes(limit)}`, percent };
}

// filterReports narrows a list by container (substring, case-insensitive) and
// reason ("all" or a reason value).
export function filterReports(reports, { container = '', reason = 'all' } = {}) {
  const q = container.trim().toLowerCase();
  return (reports || []).filter((r) => {
    if (reason !== 'all' && r.reason !== reason) return false;
    if (q && !`${r.container_name} ${r.container_id}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

// groupByContainer folds a newest-first list into one entry per container, most
// recently crashed first, each with its report count and worst severity.
export function groupByContainer(reports) {
  const rank = { info: 0, medium: 1, high: 2, critical: 3 };
  const groups = new Map();
  for (const r of reports || []) {
    const key = `${r.node_id || ''}/${r.container_name}`;
    let g = groups.get(key);
    if (!g) {
      g = { key, name: r.container_name, node: r.node_id || '', count: 0, latest: r, severity: 'info', reports: [] };
      groups.set(key, g);
    }
    g.count += 1;
    g.reports.push(r);
    const s = reasonSeverity(r);
    if (rank[s] > rank[g.severity]) g.severity = s;
  }
  return [...groups.values()].sort((a, b) => Date.parse(b.latest.created_at) - Date.parse(a.latest.created_at));
}

// containerNames lists the distinct containers in a set of reports, sorted.
export function containerNames(reports) {
  return [...new Set((reports || []).map((r) => r.container_name))].sort((a, b) => a.localeCompare(b));
}

// mergeReports appends a further page to a list, newest first, without
// duplicates (a refresh and a "load more" may overlap).
export function mergeReports(existing, incoming) {
  const seen = new Set();
  const out = [];
  for (const r of [...(existing || []), ...(incoming || [])]) {
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    out.push(r);
  }
  return out.sort((a, b) => b.id - a.id);
}

// buildQuery composes the list request's query string.
export function buildQuery({ container, limit, beforeId } = {}) {
  const params = new URLSearchParams();
  if (container) params.set('container', container);
  if (limit) params.set('limit', String(limit));
  if (beforeId) params.set('before_id', String(beforeId));
  const s = params.toString();
  return s ? `?${s}` : '';
}

// scopeNote is the sentence explaining what a list does not cover ("" when it
// covers everything the user could expect).
export function scopeNote(scope) {
  if (!scope) return '';
  if (scope.note) return scope.note;
  if (scope.remote_nodes_included === false && scope.mode === 'hub') {
    return 'Only this hub’s own containers are covered.';
  }
  return '';
}

// timeline turns a report into the started -> ran for -> died story.
export function timeline(report) {
  if (!report) return [];
  const died = report.finished_at || report.created_at;
  const steps = [
    { key: 'started', label: 'Started', at: report.started_at || null, detail: report.started_at ? '' : 'start time unknown' },
    { key: 'died', label: report.exit_code < 0 ? 'Memory exhausted' : 'Died', at: died, detail: exitLabel(report) },
  ];
  if (report.uptime_seconds !== null && report.uptime_seconds !== undefined) {
    steps.splice(1, 0, { key: 'uptime', label: 'Ran for', at: null, detail: formatUptime(report.uptime_seconds) });
  }
  if (report.created_at && report.finished_at && report.created_at !== report.finished_at) {
    steps.push({ key: 'captured', label: 'Report captured', at: report.created_at, detail: '' });
  }
  return steps;
}

// changeNotice is the warning shown when the configuration or image changed
// since the previous crash ("" when it did not).
export function changeNotice(report) {
  if (!report?.changed_since_last_run) return '';
  if (report.prev_config_hash && report.config_hash && report.prev_config_hash !== report.config_hash) {
    return 'The compose configuration changed since the previous crash report (config hash differs).';
  }
  return 'The image changed since the previous crash report.';
}

// logNotice explains why the logs are missing or incomplete ("" when complete).
export function logNotice(report) {
  if (!report) return '';
  if (report.logs_note) return report.logs_note;
  if (report.logs_unavailable) return 'Logs could not be captured.';
  if (report.logs_omitted) return 'Logs were skipped for this report because the container is crash-looping.';
  if (report.logs_truncated) return 'Only the newest part of the logs is shown.';
  return '';
}

// restartTarget picks the container the restart operation should act on from the
// current container list: the very container that crashed while it still
// exists, otherwise the local container that now carries its name. Remote
// containers are never offered: reports are captured on this node only, and a
// remote container with the same name is a different workload. It returns null
// when there is no such container (it was removed, or is not visible).
export function restartTarget(report, containers) {
  if (!report || !Array.isArray(containers)) return null;
  const local = containers.filter((c) => !c.is_remote);
  const exact = report.container_id ? local.find((c) => c.id === report.container_id) : null;
  const match = exact || local.find((c) => c.name === report.container_name);
  return match ? match.id : null;
}

// sparkline scales a series into SVG polyline points. `max` (for example the
// memory limit) fixes the top of the chart when it is above every value, so a
// series close to its limit visibly nears the top. `limitY` is where that limit
// line is drawn.
export function sparkline(values, { width = 240, height = 48, pad = 2, max } = {}) {
  const nums = (values || []).filter((v) => Number.isFinite(v));
  if (nums.length === 0) return { points: '', count: 0, min: 0, max: 0, last: 0, limitY: null };
  const top = Math.max(...nums, Number.isFinite(max) && max > 0 ? max : 0);
  const span = top || 1;
  const w = width - 2 * pad;
  const h = height - 2 * pad;
  const y = (v) => Math.round((pad + h - (v / span) * h) * 10) / 10;
  const step = nums.length > 1 ? w / (nums.length - 1) : 0;
  const pts = nums.map((v, i) => `${Math.round((pad + i * step) * 10) / 10},${y(v)}`);
  if (nums.length === 1) pts.push(`${pad + w},${y(nums[0])}`);
  return {
    points: pts.join(' '),
    count: nums.length,
    min: Math.min(...nums),
    max: Math.max(...nums),
    last: nums[nums.length - 1],
    limitY: Number.isFinite(max) && max > 0 ? y(max) : null,
  };
}

// sampleSeries extracts the CPU and memory series from a report's samples.
export function sampleSeries(samples) {
  const list = Array.isArray(samples) ? samples : [];
  return { cpu: list.map((s) => s.cpu), memory: list.map((s) => s.memory), from: list[0]?.t || null, to: list[list.length - 1]?.t || null };
}

// relativeTime is timeAgo with an empty-string guard for the UI.
export function relativeTime(value, now = Date.now()) {
  if (!value) return '';
  return timeAgo(value, now);
}

// changeKindLabel names the source of a recent change.
export function changeKindLabel(kind) {
  switch (kind) {
    case 'audit':
      return 'Audit';
    case 'operation':
      return 'Operation';
    case 'update':
      return 'Image update';
    case 'gitops':
      return 'GitOps';
    default:
      return 'Change';
  }
}

// healthSummary is a one-line description of the health state at death.
export function healthSummary(health) {
  if (!health) return '';
  const streak = health.failing_streak > 0 ? `, ${health.failing_streak} failed checks in a row` : '';
  return `${health.status || 'unknown'}${streak}`;
}
