// Pure helpers behind the posture and detections pages. Nothing here touches
// Vue, the DOM or the network, so every rule is unit-tested with `node --test`
// (frontend/tests/posture-*.test.js).

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

// severityRank orders severities (higher is worse); unknown values rank lowest.
export function severityRank(severity) {
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, severity) ? SEVERITY_RANK[severity] : -1;
}

export function severityLabel(severity) {
  return severity ? severity.charAt(0).toUpperCase() + severity.slice(1) : 'Unknown';
}

// severityBadge maps a posture severity to the app's badge classes: critical
// and high are errors, medium a warning, low and info stay quiet.
export function severityBadge(severity) {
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

// ---- score ---------------------------------------------------------------

// The server owns the formula (see feat_posture_score.go) and sends the grade
// with the score; these thresholds are only used when a grade is missing and
// must match it.
export function scoreGrade(score) {
  if (typeof score !== 'number' || !Number.isFinite(score)) return 'unknown';
  if (score >= 85) return 'good';
  if (score >= 60) return 'fair';
  if (score >= 35) return 'poor';
  return 'critical';
}

const GRADE_COLORS = {
  good: 'var(--success)',
  fair: '#84cc16',
  poor: 'var(--warning)',
  critical: 'var(--error)',
  unknown: 'var(--text-mute)',
};

const GRADE_LABELS = { good: 'Good', fair: 'Fair', poor: 'Needs work', critical: 'At risk', unknown: 'Not evaluated' };

// scoreColor returns the CSS colour for a score (or for an explicit grade).
export function scoreColor(score, grade) {
  return GRADE_COLORS[grade && GRADE_COLORS[grade] ? grade : scoreGrade(score)];
}

export function gradeLabel(score, grade) {
  return GRADE_LABELS[grade && GRADE_LABELS[grade] ? grade : scoreGrade(score)];
}

// ringGeometry returns the stroke values that draw `score` percent of an SVG
// circle of the given radius: dasharray is the full circumference and the
// offset hides the unfilled part.
export function ringGeometry(score, radius = 52) {
  const pct = clamp(Number.isFinite(score) ? score : 0, 0, 100);
  const circumference = 2 * Math.PI * radius;
  return { circumference, dashOffset: circumference * (1 - pct / 100), percent: pct };
}

// deltaLabel renders the change since the previous snapshot: "+3", "-2", "no change".
export function deltaLabel(delta) {
  if (typeof delta !== 'number' || !Number.isFinite(delta)) return '';
  if (delta === 0) return 'no change';
  return delta > 0 ? `+${delta}` : `${delta}`;
}

// deltaTone says whether a score change is good or bad news.
export function deltaTone(delta) {
  if (typeof delta !== 'number' || delta === 0) return 'neutral';
  return delta > 0 ? 'good' : 'bad';
}

function clamp(n, lo, hi) {
  return Math.min(hi, Math.max(lo, n));
}

function round(n) {
  return Math.round(n * 10) / 10;
}

// sparkline turns the trend ([{ time, score }], oldest first) into SVG path
// data for a width x height box. The vertical range follows the data but is
// never narrower than 10 points, so a stable score is drawn as a flat line
// instead of noise. Returns null when there are fewer than two points.
export function sparkline(trend, width = 160, height = 40, pad = 3) {
  const points = (Array.isArray(trend) ? trend : []).filter((p) => p && Number.isFinite(p.score));
  if (points.length < 2) return null;

  let lo = Math.min(...points.map((p) => p.score));
  let hi = Math.max(...points.map((p) => p.score));
  if (hi - lo < 10) {
    const mid = (hi + lo) / 2;
    lo = mid - 5;
    hi = mid + 5;
  }
  if (lo < 0) {
    hi -= lo;
    lo = 0;
  }
  if (hi > 100) {
    lo = Math.max(0, lo - (hi - 100));
    hi = 100;
  }

  const innerW = width - pad * 2;
  const innerH = height - pad * 2;
  const coords = points.map((p, i) => ({
    x: round(pad + (innerW * i) / (points.length - 1)),
    y: round(pad + innerH * (1 - (p.score - lo) / (hi - lo))),
  }));
  const line = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.x},${c.y}`).join(' ');
  const baseline = round(height - pad);
  const area = `${line} L${coords[coords.length - 1].x},${baseline} L${coords[0].x},${baseline} Z`;
  return { line, area, first: coords[0], last: coords[coords.length - 1], min: lo, max: hi, count: points.length };
}

// ---- findings --------------------------------------------------------------

// sortFindings puts the most serious, most recently seen findings first
// without mutating the input.
export function sortFindings(findings) {
  return [...(findings || [])].sort(
    (a, b) =>
      severityRank(b.severity) - severityRank(a.severity) ||
      (Date.parse(b.last_seen) || 0) - (Date.parse(a.last_seen) || 0) ||
      (a.id || 0) - (b.id || 0),
  );
}

// countsBySeverity tallies findings per severity (all five keys are present).
export function countsBySeverity(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings || []) {
    if (f.severity in counts) counts[f.severity] += 1;
  }
  return counts;
}

// totalOf sums a counts map.
export function totalOf(counts) {
  return Object.values(counts || {}).reduce((sum, n) => sum + (Number.isFinite(n) ? n : 0), 0);
}

// tabCounts counts findings per category for the tab labels.
export function tabCounts(findings) {
  const counts = { container: 0, image: 0, host: 0 };
  for (const f of findings || []) {
    if (f.subject_kind in counts) counts[f.subject_kind] += 1;
  }
  return counts;
}

// visibleTabs lists the tabs a viewer gets: host findings only exist for
// administrators and accounts with system health access.
export function visibleTabs(hostVisible) {
  return hostVisible ? ['container', 'image', 'host'] : ['container', 'image'];
}

// defaultTab picks the first tab that has findings, so the page never opens on
// an empty tab when another one has something to show.
export function defaultTab(counts, tabs) {
  return tabs.find((t) => counts[t] > 0) || tabs[0];
}

// filterFindings applies the page's filters: category tab, severity and a
// case-insensitive search over subject, rule, title, detail, project and image.
export function filterFindings(findings, { category = '', severity = '', search = '' } = {}) {
  const needle = search.trim().toLowerCase();
  return (findings || []).filter((f) => {
    if (category && f.subject_kind !== category) return false;
    if (severity && f.severity !== severity) return false;
    if (!needle) return true;
    return [f.subject, f.rule_id, f.title, f.detail, f.project, f.image].some((v) => typeof v === 'string' && v.toLowerCase().includes(needle));
  });
}

const GROUP_KEYS = {
  subject: (f) => f.subject || '(unknown)',
  rule: (f) => (f.rule_id ? `${f.rule_id} ${f.title || ''}`.trim() : '(unknown)'),
  severity: (f) => f.severity || 'unknown',
  project: (f) => f.project || '(no project)',
};

// groupFindings groups findings by subject, rule, severity or project. Groups
// are ordered worst first (highest severity inside, then most findings, then
// name) and the findings inside a group are sorted like sortFindings.
export function groupFindings(findings, by = 'subject') {
  const keyOf = GROUP_KEYS[by] || GROUP_KEYS.subject;
  const groups = new Map();
  for (const f of findings || []) {
    const key = keyOf(f);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  return [...groups.entries()]
    .map(([key, items]) => {
      const sorted = sortFindings(items);
      return { key, items: sorted, worst: sorted[0].severity, counts: countsBySeverity(sorted) };
    })
    .sort((a, b) => severityRank(b.worst) - severityRank(a.worst) || b.items.length - a.items.length || a.key.localeCompare(b.key));
}

// ---- fixes -------------------------------------------------------------------

// safeFixLink accepts an in-app path or an https URL and rejects everything
// else (javascript:, data:, protocol-relative //host): the target comes from
// server data and ends up in an href.
export function safeFixLink(url) {
  if (typeof url !== 'string' || !url) return '';
  if (url.startsWith('/') && !url.startsWith('//') && !url.includes('\\')) return url;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' ? parsed.href : '';
  } catch {
    return '';
  }
}

export function isInternalLink(url) {
  return typeof url === 'string' && url.startsWith('/') && !url.startsWith('//');
}

// fixKind says how a finding's remedy is applied: "op" runs an audited
// operation in place, "link" opens the page where the change is made.
export function fixKind(fix) {
  if (!fix) return null;
  if (typeof fix.op_id === 'string' && fix.op_id) return 'op';
  if (safeFixLink(fix.url)) return 'link';
  return null;
}

// opRequest builds the body for POST /api/operations/:id/run.
export function opRequest(fix, { dryRun = true, force = false } = {}) {
  return { params: { ...(fix?.params || {}) }, dry_run: dryRun, force };
}

// interpretOpResponse turns the operations API response into what the confirm
// dialog shows. The API returns a run report for everything that reached the
// engine (also for denied and blocked runs) and { error } for bad requests.
export function interpretOpResponse(res) {
  const report = res && res.data && res.data.run ? res.data : null;
  if (!report) {
    return { status: 'failed', message: (res && res.error) || 'The request failed.', findings: [], canForce: false, ok: false };
  }
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const status = report.run.status;
  return {
    status,
    message: report.plan || report.run.message || report.result?.message || '',
    findings,
    canForce: status === 'blocked' && findings.some((f) => f.overridable),
    ok: status === 'succeeded' || status === 'dry_run',
  };
}

// ---- accepting risk ----------------------------------------------------------

export const ACCEPT_MAX_DAYS = 90;
export const ACCEPT_DEFAULT_DAYS = 30;
export const ACCEPT_REASON_MAX = 500;
export const ACCEPT_PRESETS = [7, 30, 90];

// validateAccept mirrors the server's checks so the dialog can explain a
// problem before sending; the server stays the authority.
export function validateAccept({ reason, days }) {
  const text = (reason || '').trim();
  if (!text) return 'Please give a reason.';
  if ([...text].length > ACCEPT_REASON_MAX) return `The reason must be at most ${ACCEPT_REASON_MAX} characters.`;
  const n = Number(days);
  if (!Number.isInteger(n) || n < 1 || n > ACCEPT_MAX_DAYS) return `Choose between 1 and ${ACCEPT_MAX_DAYS} days.`;
  return '';
}

// acceptUntil is the date an acceptance of `days` days started at `now` ends.
export function acceptUntil(days, now = Date.now()) {
  return new Date(now + days * 24 * 3600 * 1000);
}

// ---- permissions (UI convenience only: the server re-checks everything) --------

export function canScan(user) {
  return !!user && (user.is_admin === true || user.can_view_system_health === true);
}

export function canAccept(user) {
  return !!user && user.is_admin === true;
}

// canAckDetection mirrors canAcknowledge in feat_posture_detect_api.go.
export function canAckDetection(user) {
  return !!user && (user.is_admin === true || ['can_start', 'can_stop', 'can_restart', 'can_delete', 'can_shell'].some((k) => user[k] === true));
}

// ---- detections --------------------------------------------------------------

export const SINCE_OPTIONS = [
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
];

// sortDetections lists detections newest first without mutating the input.
export function sortDetections(list) {
  return [...(list || [])].sort((a, b) => (Date.parse(b.time) || 0) - (Date.parse(a.time) || 0) || (b.id || 0) - (a.id || 0));
}

// filterDetections applies the filters that need no request: a text search and
// "out-of-band only", which hides what LightHouse's own audit log accounts for.
export function filterDetections(list, { search = '', outOfBandOnly = false } = {}) {
  const needle = search.trim().toLowerCase();
  return (list || []).filter((d) => {
    if (outOfBandOnly && d.attributed) return false;
    if (!needle) return true;
    return [d.subject, d.rule_id, d.title, d.summary, d.mitre].some((v) => typeof v === 'string' && v.toLowerCase().includes(needle));
  });
}

// humanizeKey renders an evidence key for display: "new_ports" -> "New ports".
export function humanizeKey(key) {
  const text = String(key || '').replace(/[_-]+/g, ' ').trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : '';
}

const PARAM_LABELS = {
  container: 'Container',
  memory_mb: 'Memory limit (MB)',
  cpus: 'CPU limit',
  pids_limit: 'Process limit',
  policy: 'Restart policy',
  max_retries: 'Maximum retries',
};

// paramLabel names an operation parameter for the fix confirmation.
export function paramLabel(key) {
  return PARAM_LABELS[key] || humanizeKey(key);
}

// evidenceRows turns the evidence map into display rows sorted by key; values
// are strings cut at `max` characters.
export function evidenceRows(evidence, max = 300) {
  return Object.entries(evidence || {})
    .map(([key, value]) => {
      const text = String(value ?? '');
      return { key, label: humanizeKey(key), value: text.length > max ? `${text.slice(0, max)}…` : text };
    })
    .sort((a, b) => a.key.localeCompare(b.key));
}

// attributionLabel says whether LightHouse's own audit log accounts for a detection.
export function attributionLabel(d) {
  if (!d) return '';
  if (d.attributed) {
    const who = d.evidence?.lighthouse_user;
    return who ? `Done through LightHouse by ${who}` : 'Done through LightHouse';
  }
  return 'Not done through LightHouse';
}

// mitreLink returns the technique page only when it is on attack.mitre.org.
export function mitreLink(d) {
  const url = d?.mitre_url;
  return typeof url === 'string' && url.startsWith('https://attack.mitre.org/') ? url : '';
}

// detectionCounts tallies detections for the page header.
export function detectionCounts(list) {
  const out = { total: 0, new: 0, outOfBand: 0, critical: 0, high: 0 };
  for (const d of list || []) {
    out.total += 1;
    if (d.status === 'new') out.new += 1;
    if (!d.attributed) out.outOfBand += 1;
    if (d.severity === 'critical') out.critical += 1;
    if (d.severity === 'high') out.high += 1;
  }
  return out;
}

// parseAllowlist splits a pasted registry allow-list (commas, spaces or
// newlines), lower-cases it and drops blanks and duplicates.
export function parseAllowlist(text) {
  const seen = new Set();
  const out = [];
  for (const part of String(text || '').split(/[\s,]+/)) {
    const entry = part.trim().toLowerCase();
    if (entry && !seen.has(entry)) {
      seen.add(entry);
      out.push(entry);
    }
  }
  return out;
}

const REGISTRY_ENTRY = /^(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/;

// validateAllowlist returns a message for the first problem, or ''. It mirrors
// cleanRegistryAllowlist on the server.
export function validateAllowlist(entries) {
  if (entries.length > 50) return 'At most 50 registries may be listed.';
  const bad = entries.find((e) => e.length > 253 || !REGISTRY_ENTRY.test(e));
  return bad ? `"${bad.slice(0, 60)}" is not a valid registry host (use host, host:port or *.domain).` : '';
}

// ---- links ------------------------------------------------------------------------

// containerLinkMap maps the names of the local containers to their IDs. Findings
// and detections are keyed by container name, but a container's page is
// addressed by ID. Containers on remote nodes are left out: posture only covers
// the local daemon, and a remote container may share a name with a local one.
export function containerLinkMap(containers) {
  const map = new Map();
  for (const c of Array.isArray(containers) ? containers : []) {
    if (c && !c.is_remote && typeof c.name === 'string' && c.name && typeof c.id === 'string' && c.id) map.set(c.name, c.id);
  }
  return map;
}

// ---- feedback ------------------------------------------------------------------

// scanFeedback phrases the outcome of POST /api/posture/scan.
export function scanFeedback(res) {
  if (res.ok) {
    const ev = res.data || {};
    return { type: 'success', title: 'Scan finished', message: `Evaluated ${ev.containers ?? 0} containers and ${ev.images ?? 0} images; score ${ev.score ?? '?'}.` };
  }
  switch (res.status) {
    case 429: {
      const wait = res.data?.retry_after_seconds;
      return { type: 'warning', title: 'Scanned moments ago', message: wait ? `Try again in ${wait} seconds.` : 'Try again shortly.' };
    }
    case 409:
      return { type: 'warning', title: 'Scan in progress', message: 'An evaluation is already running; the results will appear shortly.' };
    case 503:
      return { type: 'error', title: 'Docker unavailable', message: 'LightHouse cannot reach the Docker daemon.' };
    case 403:
      return { type: 'error', title: 'Not allowed', message: 'Scanning needs administrator or system health access.' };
    default:
      return { type: 'error', title: 'Scan failed', message: res.error || 'The scan could not be completed.' };
  }
}

// changeSummary phrases "what changed since the previous evaluation".
export function changeSummary(changes) {
  if (!changes) return '';
  if (changes.baseline) return 'This is the first evaluation, so there is nothing to compare with yet.';
  const n = changes.new_total || 0;
  const r = changes.resolved_total || 0;
  if (!n && !r) return 'Nothing changed since the previous evaluation.';
  const bits = [];
  if (n) bits.push(`${n} new`);
  if (r) bits.push(`${r} resolved`);
  return `${bits.join(' and ')} since the previous evaluation.`;
}
