// Pure helpers for the supply-chain views (Scans and SBOM). They have no Vue,
// DOM or network dependencies so they can be unit-tested with `node --test`.
import { timeAgo, plural } from '../_shared/format.js';

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
export const MAX_SUPPRESSION_DAYS = 365;

const SEVERITY_RANK = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1 };

// normalizeSeverity upper-cases a severity and maps anything unrecognised to
// UNKNOWN, like the backend does.
export function normalizeSeverity(value) {
  const s = String(value ?? '').trim().toUpperCase();
  return SEVERITY_RANK[s] ? s : 'UNKNOWN';
}

export function severityRank(value) {
  return SEVERITY_RANK[normalizeSeverity(value)];
}

// ─── priority ────────────────────────────────────────────────────────────────

// priorityBand mirrors the backend: urgent from 70, high from 50, medium from 25.
export function priorityBand(priority) {
  const p = Number(priority);
  if (!Number.isFinite(p)) return 'low';
  if (p >= 70) return 'urgent';
  if (p >= 50) return 'high';
  if (p >= 25) return 'medium';
  return 'low';
}

const PRIORITY_STYLES = {
  urgent: { label: 'Urgent', cssClass: 'prio-urgent', color: 'var(--error)' },
  high: { label: 'High', cssClass: 'prio-high', color: 'var(--warning)' },
  medium: { label: 'Medium', cssClass: 'prio-medium', color: 'var(--accent)' },
  low: { label: 'Low', cssClass: 'prio-low', color: 'var(--text-mute)' },
};

// priorityStyle says how to show a priority score: its band, label, CSS class
// and colour variable. A band name is accepted as well as a number.
export function priorityStyle(priorityOrBand) {
  const band = typeof priorityOrBand === 'string' && PRIORITY_STYLES[priorityOrBand]
    ? priorityOrBand
    : priorityBand(priorityOrBand);
  return { band, ...PRIORITY_STYLES[band] };
}

const SEVERITY_COLORS = {
  CRITICAL: 'var(--error)',
  HIGH: '#f97316',
  MEDIUM: 'var(--warning)',
  LOW: 'var(--text-mute)',
  UNKNOWN: 'var(--text-mute)',
};

export function severityColor(value) {
  return SEVERITY_COLORS[normalizeSeverity(value)];
}

// formatEpss renders an EPSS probability (0..1) as a percentage; missing data is
// "n/a", never 0%, because "unknown" and "very unlikely" are different things.
export function formatEpss(value) {
  if (value === null || value === undefined || value === '') return 'n/a';
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0 || n > 1) return 'n/a';
  const pct = n * 100;
  if (pct > 0 && pct < 0.1) return '<0.1%';
  return `${pct.toFixed(pct >= 10 ? 0 : 1)}%`;
}

// ─── findings ────────────────────────────────────────────────────────────────

// safeHttpUrl keeps only http(s) links: advisory URLs come from the scanner's
// vulnerability data and end up in an href, where a javascript: URL would run.
export function safeHttpUrl(value) {
  if (typeof value !== 'string' || !value) return '';
  try {
    const u = new URL(value);
    return u.protocol === 'https:' || u.protocol === 'http:' ? value : '';
  } catch {
    return '';
  }
}

const OS_TARGET_TYPES = new Set([
  'alpine', 'debian', 'ubuntu', 'centos', 'rhel', 'redhat', 'fedora',
  'amazon', 'oracle', 'suse', 'opensuse', 'opensuse-leap',
  'opensuse-tumbleweed', 'sles', 'rocky', 'alma', 'wolfi', 'chainguard',
  'photon', 'mariner', 'cbl-mariner', 'azurelinux',
]);

// classifyTargetLayer segregates a Trivy target into 'os' (OS packages) or
// 'app' (application/language dependencies).
export function classifyTargetLayer(target) {
  const cls = String(target?.Class ?? '').trim().toLowerCase();
  if (cls === 'os-pkgs') return 'os';
  if (cls === 'lang-pkgs') return 'app';
  const typ = String(target?.Type ?? '').trim().toLowerCase();
  if (OS_TARGET_TYPES.has(typ)) return 'os';
  return 'app';
}

// flattenFindings lists every vulnerability of a parsed Trivy report with the
// fields the UI shows. Enrichment fields are optional: a report fetched without
// ?enrich=1 simply has no priority.
export function flattenFindings(data) {
  const out = [];
  for (const target of data?.Results ?? []) {
    const layer = classifyTargetLayer(target);
    const targetType = target?.Type ?? '';
    for (const v of target?.Vulnerabilities ?? []) {
      const fix = typeof v.fix_available === 'boolean' ? v.fix_available : Boolean(v.FixedVersion);
      const hasPriority = Number.isFinite(Number(v.priority)) && v.priority !== null && v.priority !== undefined;
      out.push({
        key: `${v.VulnerabilityID}|${v.PkgName}|${v.InstalledVersion}|${target.Target}`,
        target: target.Target ?? '',
        targetType,
        layer,
        id: v.VulnerabilityID ?? '',
        pkg: v.PkgName ?? '',
        installed: v.InstalledVersion ?? '',
        fixed: v.FixedVersion ?? '',
        severity: normalizeSeverity(v.Severity),
        title: v.Title ?? '',
        url: safeHttpUrl(v.PrimaryURL),
        fix,
        epss: v.epss ?? null,
        percentile: v.epss_percentile ?? null,
        kev: v.kev === true,
        priority: hasPriority ? Number(v.priority) : null,
        suppressed: v.suppressed === true,
        suppression: v.suppression ?? null,
      });
    }
  }
  return out;
}

// sortFindings orders by priority (when known), then severity, then ID.
export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const pa = a.priority ?? -1;
    const pb = b.priority ?? -1;
    if (pa !== pb) return pb - pa;
    const sa = severityRank(a.severity);
    const sb = severityRank(b.severity);
    if (sa !== sb) return sb - sa;
    return String(a.id).localeCompare(String(b.id)) || String(a.pkg).localeCompare(String(b.pkg));
  });
}

// filterFindings applies the Scans toggles, layer filter, and the text search.
export function filterFindings(findings, { fixableOnly = false, showSuppressed = false, query = '', layer = 'all' } = {}) {
  const q = query.trim().toLowerCase();
  return findings.filter((f) => {
    if (f.suppressed && !showSuppressed) return false;
    if (fixableOnly && !f.fix) return false;
    if ((layer === 'os' || layer === 'app') && f.layer !== layer) return false;
    if (q && !`${f.id} ${f.pkg} ${f.title}`.toLowerCase().includes(q)) return false;
    return true;
  });
}

// countByLayer summarizes finding counts across OS and Application layers
// under the active non-layer filters.
export function countByLayer(findings, { fixableOnly = false, showSuppressed = false, query = '' } = {}) {
  const base = filterFindings(findings, { fixableOnly, showSuppressed, query, layer: 'all' });
  let os = 0;
  let app = 0;
  for (const f of base) {
    if (f.layer === 'os') os += 1;
    else app += 1;
  }
  return { all: base.length, os, app };
}

// parseScanResult turns the GET /api/images/scans response into what a scan card
// shows. A stored {"Error": "..."} marker is a failed scan, not "0 findings".
export function parseScanResult(wrapper) {
  const base = {
    createdAt: wrapper?.created_at ?? '',
    imageDigest: wrapper?.image_digest ?? '',
    dbUpdatedAt: wrapper?.db_updated_at ?? '',
    suppressedCount: Number(wrapper?.suppressed_count) || 0,
    counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
    total: 0,
    fixable: 0,
    kev: 0,
    data: null,
    error: '',
  };
  let data;
  try {
    data = JSON.parse(wrapper?.result ?? 'null');
  } catch {
    return { ...base, error: 'The stored scan result is unreadable.' };
  }
  if (!data || typeof data !== 'object') return { ...base, data: data ?? {} };
  if (data.Error) return { ...base, data, error: String(data.Error) };

  for (const f of flattenFindings(data)) {
    if (f.suppressed) continue;
    base.total += 1;
    base.counts[f.severity] += 1;
    if (f.fix) base.fixable += 1;
    if (f.kev) base.kev += 1;
  }
  return { ...base, data };
}

// ─── diff ────────────────────────────────────────────────────────────────────

export const DIFF_KINDS = ['new', 'fixed', 'unchanged'];

const DIFF_SIGNS = { new: '+', fixed: '\u2212', unchanged: '=' };
const DIFF_CLASSES = { new: 'diff-new', fixed: 'diff-fixed', unchanged: 'diff-same' };
const DIFF_LABELS = { new: 'New', fixed: 'Fixed', unchanged: 'Unchanged' };

export const diffSign = (kind) => DIFF_SIGNS[kind] ?? '';
export const diffClass = (kind) => DIFF_CLASSES[kind] ?? '';
export const diffLabel = (kind) => DIFF_LABELS[kind] ?? kind;

// diffCounts reads the counts of a diff response, falling back to list lengths.
export function diffCounts(diff) {
  const counts = diff?.counts ?? {};
  return Object.fromEntries(DIFF_KINDS.map((k) => [k, Number.isFinite(counts[k]) ? counts[k] : (diff?.[k] ?? []).length]));
}

// summarizeDiff is the one-line summary: "3 new, 2 fixed, 12 unchanged".
export function summarizeDiff(diff) {
  const c = diffCounts(diff);
  return `${c.new} new, ${c.fixed} fixed, ${c.unchanged} unchanged`;
}

export function diffIsEmpty(diff) {
  const c = diffCounts(diff);
  return c.new === 0 && c.fixed === 0;
}

// diffRows flattens a diff response into display rows: each carries its kind,
// the +/\u2212/= sign and CSS class, so the view only has to render.
export function diffRows(diff, { showUnchanged = false } = {}) {
  const kinds = showUnchanged ? DIFF_KINDS : ['new', 'fixed'];
  const rows = [];
  for (const kind of kinds) {
    for (const f of diff?.[kind] ?? []) {
      rows.push({
        key: `${kind}|${f.vulnerability_id}|${f.package}|${f.installed_version}`,
        kind,
        sign: diffSign(kind),
        cls: diffClass(kind),
        id: f.vulnerability_id,
        pkg: f.package,
        installed: f.installed_version,
        fixed: f.fixed_version ?? '',
        severity: normalizeSeverity(f.severity),
        title: f.title ?? '',
        url: safeHttpUrl(f.primary_url),
        priority: Number.isFinite(f.priority) ? f.priority : null,
        kev: f.kev === true,
        epss: f.epss ?? null,
        fix: f.fix_available === true,
      });
    }
  }
  return rows;
}

// ─── history ─────────────────────────────────────────────────────────────────

export function formatDigest(digest) {
  const m = /^(sha256:)([0-9a-f]{12})[0-9a-f]*$/i.exec(String(digest ?? ''));
  return m ? `${m[1]}${m[2]}\u2026` : String(digest ?? '');
}

// pickDefaultPair chooses what to compare when the history opens: the two most
// recent successful scans (history arrives newest first). It returns the older
// as `from` and the newer as `to`, or null when there are fewer than two.
export function pickDefaultPair(scans) {
  const ok = (scans ?? []).filter((s) => s.status === 'ok');
  if (ok.length < 2) return null;
  return { from: ok[1].id, to: ok[0].id };
}

// toggleComparePick keeps at most two picked scan IDs; picking a third drops the
// oldest pick. The result is ordered by ID so `from` is always the older scan.
export function toggleComparePick(picked, id) {
  const next = picked.includes(id) ? picked.filter((p) => p !== id) : [...picked, id].slice(-2);
  return next.sort((a, b) => a - b);
}

export function scanStatusLabel(scan) {
  if (scan?.status === 'error') return 'Failed';
  const c = scan?.counts ?? {};
  return `${c.total ?? 0} findings`;
}

// ─── suppressions ────────────────────────────────────────────────────────────

export const VULN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;

// validateSuppression mirrors the server's rules so the form can explain
// problems before sending; the server stays the authority.
export function validateSuppression(form, { isAdmin = false } = {}) {
  const errors = {};
  if (!VULN_ID_RE.test(String(form.vulnId ?? '').trim())) errors.vulnId = 'Enter a vulnerability ID such as CVE-2024-1234.';
  const reason = String(form.reason ?? '').replace(/\s+/g, ' ').trim();
  if (reason.length < 3) errors.reason = 'A reason is required.';
  else if (reason.length > 500) errors.reason = 'Keep the reason under 500 characters.';
  const days = Number(form.days);
  if (!Number.isInteger(days) || days < 1 || days > MAX_SUPPRESSION_DAYS) {
    errors.days = `Choose between 1 and ${MAX_SUPPRESSION_DAYS} days.`;
  }
  const scope = form.scope || 'image';
  if (scope !== 'image' && scope !== 'global') errors.scope = 'Unknown scope.';
  if (scope === 'global' && !isAdmin) errors.scope = 'Only administrators can suppress everywhere.';
  if (scope === 'image' && !String(form.image ?? '').trim()) errors.scope = 'An image is required.';
  if (String(form.owner ?? '').trim().length > 100) errors.owner = 'Keep the owner under 100 characters.';
  return { ok: Object.keys(errors).length === 0, errors };
}

export const EXPIRY_PRESETS = [
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days' },
  { days: 180, label: '6 months' },
  { days: 365, label: '1 year' },
];

export function newSuppressionForm({ vulnId = '', image = '', scope = 'image' } = {}) {
  return { vulnId, scope, image, reason: '', days: 30, owner: '' };
}

const SCOPE_LABELS = {
  global: 'Global',
  team: 'Team',
  image: 'Image',
};

export function suppressionScopeLabel(scope) {
  return SCOPE_LABELS[String(scope ?? '').toLowerCase()] ?? 'Image';
}

export function isSuppressionExpired(s, now = Date.now()) {
  if (s?.expired === true) return true;
  const t = Date.parse(s?.expires_at ?? '');
  return Number.isFinite(t) && t <= now;
}

// filterSuppressions filters suppression rows by expiry, scope, and search text.
export function filterSuppressions(list, { query = '', scope = 'all', includeExpired = false } = {}, now = Date.now()) {
  const q = String(query ?? '').trim().toLowerCase();
  const sFilter = String(scope ?? 'all').toLowerCase();
  return (list ?? []).filter((s) => {
    if (!includeExpired && isSuppressionExpired(s, now)) return false;
    if (sFilter !== 'all' && String(s?.scope ?? '').toLowerCase() !== sFilter) return false;
    if (q) {
      const hay = `${s?.vuln_id ?? ''} ${s?.image ?? ''} ${s?.reason ?? ''} ${s?.owner ?? ''} ${s?.created_by ?? ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

// suppressionTarget says what a suppression applies to.
export function suppressionTarget(s) {
  switch (s?.scope) {
    case 'global':
      return 'Every image';
    case 'team':
      return s.team_id ? `Team #${s.team_id}` : 'One team';
    default:
      return s?.image || 'One image';
  }
}

export function suppressionBody(form) {
  const scope = form.scope || 'image';
  const body = {
    vuln_id: String(form.vulnId).trim().toUpperCase(),
    scope,
    reason: String(form.reason).replace(/\s+/g, ' ').trim(),
    expires_in_days: Number(form.days),
  };
  if (scope === 'image') body.image = String(form.image).trim();
  const owner = String(form.owner ?? '').trim();
  if (owner) body.owner = owner;
  return body;
}

export function daysUntil(iso, now = Date.now()) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return Math.ceil((t - now) / 86400000);
}

// expiryLabel says when a suppression ends: "expires in 12 days", "expires
// tomorrow", "expires today", "expired 3 days ago".
export function expiryLabel(iso, now = Date.now()) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const day = 86400000;
  if (t <= now) {
    const ago = Math.max(1, Math.floor((now - t) / day));
    return ago === 1 ? 'expired yesterday' : `expired ${ago} days ago`;
  }
  const whole = Math.floor((t - now) / day);
  if (whole === 0) return 'expires today';
  if (whole === 1) return 'expires tomorrow';
  return `expires in ${whole} days`;
}

// ─── export ──────────────────────────────────────────────────────────────────

// reportUrl builds the GET /api/scans/report URL for the current toggles.
export function reportUrl({ format = 'csv', fixableOnly = false, includeSuppressed = false, image = '' } = {}) {
  const q = new URLSearchParams({ format: format === 'json' ? 'json' : 'csv' });
  if (fixableOnly) q.set('fixable', '1');
  if (includeSuppressed) q.set('include_suppressed', '1');
  if (image) q.set('image', image);
  return `/api/scans/report?${q.toString()}`;
}

export function downloadName(prefix, extension, now = new Date()) {
  return `${prefix}-${now.toISOString().slice(0, 10)}.${extension}`;
}

// ─── OpenVEX import ──────────────────────────────────────────────────────────

export const MAX_VEX_BYTES = 1 << 20;

// parseVexText checks an uploaded OpenVEX file before it is sent: it must be a
// JSON object of reasonable size. The server stays the authority on the content.
export function parseVexText(text, size = String(text ?? '').length) {
  if (size > MAX_VEX_BYTES) return { ok: false, error: 'The file is larger than 1 MiB.' };
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return { ok: false, error: 'The file is not valid JSON.' };
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, error: 'An OpenVEX document is a JSON object.' };
  }
  return { ok: true, doc };
}

// vexImportSummary describes the outcome of POST /api/scans/vex.
export function vexImportSummary(result) {
  const created = Number(result?.created) || 0;
  const skipped = Array.isArray(result?.skipped) ? result.skipped.length : 0;
  if (created === 0 && skipped === 0) return 'The document had no statements to import.';
  const made = `Created ${plural(created, 'suppression')}`;
  return skipped ? `${made}; ${skipped} skipped.` : `${made}.`;
}

// ─── exploit-intelligence status ─────────────────────────────────────────────

export const INTEL_STALE_HOURS = 72;
const EARLIEST_REAL_TIME = Date.parse('2000-01-01T00:00:00Z');

// intelSummary turns GET /api/scans/intel into the status line on the Scans page.
// The server's zero time means "never downloaded".
export function intelSummary(state, now = Date.now()) {
  const error = typeof state?.last_error === 'string' ? state.last_error : '';
  const updated = Date.parse(state?.updated_at ?? '');
  if (!Number.isFinite(updated) || updated < EARLIEST_REAL_TIME) {
    return {
      tone: 'warn',
      error,
      text: 'Exploit data (EPSS and CISA KEV) has not been downloaded yet, so priorities use severity and fix availability only.',
    };
  }
  const stale = (now - updated) / 3600000 > INTEL_STALE_HOURS;
  const count = (n) => Number(n || 0).toLocaleString('en-US');
  const age = timeAgo(state.updated_at, now);
  const lead = stale ? `Exploit data is out of date (last updated ${age})` : `Exploit data (EPSS and KEV) updated ${age}`;
  return {
    tone: stale ? 'warn' : 'ok',
    error,
    text: `${lead}: ${count(state.entries)} CVEs tracked, ${count(state.kev_entries)} known exploited.`,
  };
}
