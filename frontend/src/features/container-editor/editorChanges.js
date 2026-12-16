// Turns what the server sends back (diffs, findings, run reports, errors) into
// what the editor's views show. Pure: no Vue, no DOM, no network.

// The editor's form sections, in display order. The ids are the section names
// the server puts on every change.
export const SECTIONS = [
  { id: 'basics', label: 'Basics' },
  { id: 'env', label: 'Environment' },
  { id: 'ports', label: 'Ports' },
  { id: 'mounts', label: 'Mounts' },
  { id: 'networks', label: 'Networks' },
  { id: 'labels', label: 'Labels' },
  { id: 'health', label: 'Health' },
  { id: 'resources', label: 'Resources' },
  { id: 'logging', label: 'Logging' },
  { id: 'security', label: 'Security' },
];

export const sectionLabel = (id) => SECTIONS.find((s) => s.id === id)?.label ?? id;

const EXACT_LABELS = {
  image: 'Image', name: 'Name', command: 'Command', entrypoint: 'Entrypoint', user: 'User',
  working_dir: 'Working directory', hostname: 'Host name', domainname: 'Domain name', tty: 'TTY',
  stdin_open: 'Keep stdin open', init: 'Init process', stop_signal: 'Stop signal', stop_timeout: 'Stop timeout (s)',
  publish_all_ports: 'Publish all ports', network_mode: 'Network mode', dns: 'DNS servers',
  healthcheck: 'Healthcheck', 'healthcheck.test': 'Healthcheck command', 'healthcheck.interval': 'Healthcheck interval',
  'healthcheck.timeout': 'Healthcheck timeout', 'healthcheck.start_period': 'Healthcheck start period',
  'healthcheck.start_interval': 'Healthcheck start interval', 'healthcheck.retries': 'Healthcheck retries',
  restart_policy: 'Restart policy', restart_max_retries: 'Restart retries', memory: 'Memory limit',
  memory_swap: 'Memory + swap limit', cpu_shares: 'CPU shares', nano_cpus: 'CPU limit', pids_limit: 'Process limit',
  log_driver: 'Log driver', privileged: 'Privileged mode', read_only_rootfs: 'Read-only root filesystem',
  pid_mode: 'PID mode', ipc_mode: 'IPC mode',
};

const PREFIX_LABELS = [
  ['env.', 'Variable '], ['ports.', 'Port '], ['expose.', 'Exposed port '], ['mounts.', 'Mount '],
  ['networks.', 'Network '], ['labels.', 'Label '], ['log_options.', 'Log option '], ['extra_hosts.', 'Extra host '],
  ['cap_add.', 'Add capability '], ['cap_drop.', 'Drop capability '], ['security_opt.', 'Security option '],
  ['devices.', 'Device '], ['ulimits.', 'Ulimit '], ['sysctls.', 'Sysctl '],
];

// changeLabel turns a change path ("env.LOG_LEVEL", "ports.80/tcp") into words.
export function changeLabel(path) {
  const p = String(path ?? '');
  if (EXACT_LABELS[p]) return EXACT_LABELS[p];
  for (const [prefix, label] of PREFIX_LABELS) {
    if (p.startsWith(prefix)) return label + p.slice(prefix.length);
  }
  return p;
}

export const formatValue = (v) => (v === '' || v == null ? '(none)' : String(v));

// describeChange is the one-line form of a change, for logs and tooltips.
export function describeChange(change) {
  const label = changeLabel(change.path);
  if (change.kind === 'added') return `${label}: added ${formatValue(change.new)}`;
  if (change.kind === 'removed') return `${label}: removed (was ${formatValue(change.old)})`;
  return `${label}: ${formatValue(change.old)} → ${formatValue(change.new)}`;
}

const RISK_RANK = { high: 3, medium: 2, low: 1 };

// highestRisk returns "high", "medium", "low" or "" for a list of changes.
export function highestRisk(changes) {
  let best = '';
  for (const c of changes || []) {
    if ((RISK_RANK[c.risk] || 0) > (RISK_RANK[best] || 0)) best = c.risk;
  }
  return best;
}

// groupChanges buckets changes by form section, in the form's order, skipping
// sections without changes.
export function groupChanges(changes) {
  const buckets = new Map();
  for (const c of changes || []) {
    const id = c.section || 'basics';
    if (!buckets.has(id)) buckets.set(id, []);
    buckets.get(id).push(c);
  }
  const known = SECTIONS.map((s) => s.id);
  const ids = known.filter((id) => buckets.has(id)).concat([...buckets.keys()].filter((id) => !known.includes(id)));
  return ids.map((id) => ({ id, label: sectionLabel(id), changes: buckets.get(id), risk: highestRisk(buckets.get(id)) }));
}

// sectionCounts maps a section id to its number of changes.
export function sectionCounts(changes) {
  const counts = {};
  for (const c of changes || []) counts[c.section] = (counts[c.section] || 0) + 1;
  return counts;
}

// planVerdict reduces a plan to what the Apply button needs: is it blocked, can
// an administrator override the block, and how will the change be applied.
export function planVerdict(plan, { canForce = false, forced = false } = {}) {
  const findings = plan?.findings || [];
  const blockers = findings.filter((f) => f.severity === 'block');
  const overridable = blockers.length > 0 && blockers.every((f) => f.overridable);
  const blocked = blockers.length > 0 && !(overridable && canForce && forced);
  let mode = 'none';
  if (plan && ((plan.changes || []).length > 0 || plan.recreate_required)) {
    mode = plan.in_place_ok ? 'in_place' : 'recreate';
  }
  return {
    blockers,
    overridable,
    blocked,
    mode,
    warnings: findings.filter((f) => f.severity === 'warn').length,
    highRisk: (plan?.changes || []).filter((c) => c.risk === 'high').length,
  };
}

export const MODE_TEXT = {
  none: 'No changes yet.',
  in_place: 'These changes are applied in place, without restarting the container.',
  recreate: 'The container will be recreated: the new one is health-checked, and the old one comes back if it fails.',
};

// ─── apply / revert results ──────────────────────────────────────────────────

const RESULT_TITLES = {
  applied: 'Change applied',
  noop: 'Nothing to change',
  dry_run: 'Dry run',
  rolled_back: 'Rolled back: the old container is running again',
  rollback_failed: 'Rollback failed: this container needs attention',
  blocked: 'Blocked before anything was changed',
  denied: 'Not allowed',
  failed: 'The change failed',
};

// interpretRun reads the reply of an apply, revert, duplicate or rename request
// (the shape api() resolves to) into one object a result view can render.
export function interpretRun(res) {
  const data = res?.data && typeof res.data === 'object' ? res.data : {};
  const outcome = data.result?.data && typeof data.result.data === 'object' ? data.result.data : {};
  const word = typeof data.status === 'string' ? data.status : '';

  let state = 'failed';
  if (res?.ok) state = word === 'noop' || word === 'dry_run' ? word : 'applied';
  else if (['rolled_back', 'rollback_failed', 'blocked', 'denied'].includes(word)) state = word;

  const warnings = Array.isArray(outcome.warnings) ? outcome.warnings.map(String) : [];
  if (outcome.history_error) warnings.push(`The change was applied, but its history entry could not be saved: ${outcome.history_error}`);

  let title = RESULT_TITLES[state];
  if (state === 'applied' && outcome.mode === 'in_place') title = 'Updated in place';
  let message = '';
  if (res?.ok) message = data.result?.message || '';
  else message = res?.error || data.error || data.result?.message || 'The request failed.';

  return {
    state,
    title,
    message,
    reason: typeof outcome.reason === 'string' ? outcome.reason : '',
    healthOutput: typeof outcome.health_output === 'string' ? outcome.health_output : '',
    newId: typeof outcome.id === 'string' ? outcome.id : '',
    previousName: typeof outcome.previous_name === 'string' ? outcome.previous_name : '',
    mode: typeof outcome.mode === 'string' ? outcome.mode : '',
    revisionId: Number(outcome.revision_id) || 0,
    warnings,
    findings: Array.isArray(data.findings) ? data.findings : [],
    canForce: state === 'blocked' && (data.findings || []).some((f) => f.overridable),
    ok: state === 'applied' || state === 'noop' || state === 'dry_run',
  };
}

// interpretPlanError reads a failed plan (or dry-run revert) request.
export function interpretPlanError(res) {
  const data = res?.data && typeof res.data === 'object' ? res.data : {};
  const message = res?.error || data.error || 'The changes could not be checked.';
  if (res?.status === 501) return { kind: 'remote', message, field: '', dangerous: [] };
  if (res?.status === 404) return { kind: 'not_found', message, field: '', dangerous: [] };
  if (res?.status === 403) {
    const dangerous = Array.isArray(data.dangerous) ? data.dangerous : [];
    return { kind: dangerous.length ? 'dangerous' : 'forbidden', message, field: '', dangerous };
  }
  if (res?.status === 400) return { kind: 'validation', message, field: typeof data.field === 'string' ? data.field : '', dangerous: [] };
  return { kind: 'error', message, field: '', dangerous: [] };
}

// ─── history ─────────────────────────────────────────────────────────────────

const REVISION_TITLES = { initial: 'Original configuration', apply: 'Edit', revert: 'Revert', duplicate: 'Copy' };

export const revisionTitle = (rev) => REVISION_TITLES[rev?.kind] || 'Edit';

// revisionSummary lists what a revision changed ("image, env.A and 2 more").
export function revisionSummary(rev, limit = 4) {
  const paths = (rev?.changes || []).map((c) => c.path);
  if (paths.length === 0) return rev?.kind === 'initial' ? 'The state before the first edit' : 'No recorded changes';
  if (paths.length <= limit) return paths.join(', ');
  return `${paths.slice(0, limit).join(', ')} and ${paths.length - limit} more`;
}
