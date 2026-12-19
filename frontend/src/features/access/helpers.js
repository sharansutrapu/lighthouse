// Pure helpers behind the access feature's pages (projects, ownership, the
// access explainer and the pattern simulator). Nothing here imports Vue or Vite,
// so `node --test` can exercise all of it.

// ─── environments ────────────────────────────────────────────────────────────

const ENVIRONMENT_ALIASES = { production: 'prod', stage: 'staging', stg: 'staging', development: 'dev' };
const ENVIRONMENT_LABELS = { prod: 'Production', staging: 'Staging', dev: 'Development' };
const ENVIRONMENT_RANK = { prod: 0, staging: 1, dev: 2 };

// normalizeEnvironment spells an environment the way the backend stores it
// (prod|production, stg|stage|staging, dev|development); anything else is just
// trimmed and lower-cased.
export function normalizeEnvironment(value) {
  const v = String(value ?? '').trim().toLowerCase();
  return ENVIRONMENT_ALIASES[v] ?? v;
}

export function environmentLabel(env) {
  const e = normalizeEnvironment(env);
  if (!e) return 'No environment';
  return ENVIRONMENT_LABELS[e] ?? e;
}

// environmentClass picks the colour of an environment chip.
export function environmentClass(env) {
  const e = normalizeEnvironment(env);
  if (!e) return 'env-none';
  return ENVIRONMENT_RANK[e] === undefined ? 'env-other' : `env-${e}`;
}

// compareEnvironments orders prod, staging, dev, then the custom ones by name,
// and "no environment" last.
export function compareEnvironments(a, b) {
  const x = normalizeEnvironment(a);
  const y = normalizeEnvironment(b);
  if (x === y) return 0;
  if (!x) return 1;
  if (!y) return -1;
  const rx = ENVIRONMENT_RANK[x] ?? 10;
  const ry = ENVIRONMENT_RANK[y] ?? 10;
  return rx - ry || x.localeCompare(y);
}

// environmentCounts turns the backend's { env: count } map into display rows.
export function environmentCounts(environments) {
  return Object.entries(environments || {})
    .filter(([, count]) => count > 0)
    .map(([environment, count]) => ({ environment, label: environmentLabel(environment), cls: environmentClass(environment), count }))
    .sort((a, b) => compareEnvironments(a.environment, b.environment));
}

// groupByEnvironment buckets containers by their environment, in display order.
export function groupByEnvironment(containers) {
  const groups = new Map();
  for (const c of containers || []) {
    const key = normalizeEnvironment(c.environment);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(c);
  }
  return [...groups.keys()]
    .sort(compareEnvironments)
    .map((environment) => ({ environment, label: environmentLabel(environment), cls: environmentClass(environment), containers: groups.get(environment) }));
}

// ─── projects ────────────────────────────────────────────────────────────────

export const PROJECT_TIERS = ['', 'critical', 'high', 'medium', 'low'];

export function tierLabel(tier) {
  return tier ? tier.charAt(0).toUpperCase() + tier.slice(1) : '';
}

export function tierClass(tier) {
  if (tier === 'critical') return 'badge-error';
  if (tier === 'high') return 'badge-warning';
  return 'badge-dim';
}

export function stateClass(state) {
  switch (state) {
    case 'running':
      return 'badge-success';
    case 'restarting':
    case 'paused':
    case 'created':
      return 'badge-warning';
    case 'dead':
      return 'badge-error';
    default:
      return 'badge-dim';
  }
}

// countsSummary words a project's container counts: "3 running, 1 stopped".
export function countsSummary(counts) {
  const total = counts?.total ?? 0;
  if (!total) return 'No containers visible';
  const parts = [];
  if (counts.running) parts.push(`${counts.running} running`);
  if (counts.stopped) parts.push(`${counts.stopped} stopped`);
  return parts.join(', ');
}

// safeHttpUrl returns the URL when it is an absolute http(s) link and an empty
// string otherwise, so a stored value can never become a javascript: link.
export function safeHttpUrl(value) {
  if (typeof value !== 'string') return '';
  const raw = value.trim();
  if (!raw || raw.length > 2048) return '';
  try {
    const url = new URL(raw);
    return (url.protocol === 'http:' || url.protocol === 'https:') && !url.username && !url.password ? url.href : '';
  } catch {
    return '';
  }
}

// filterProjects applies the page's search box and environment filter.
// `environment` is '' (all), 'none' (containers without an environment) or an
// environment name.
export function filterProjects(projects, { query = '', environment = '' } = {}) {
  const q = query.trim().toLowerCase();
  const env = environment === 'none' ? '' : normalizeEnvironment(environment);
  return (projects || []).filter((p) => {
    if (environment && !((p.environments || {})[env] > 0)) return false;
    if (!q) return true;
    return [p.name, p.description, p.owner_team, p.tier].some((field) => (field || '').toLowerCase().includes(q));
  });
}

// environmentFilters lists the filter pills for the environments that occur.
export function environmentFilters(projects) {
  const seen = new Set();
  for (const p of projects || []) {
    for (const [env, count] of Object.entries(p.environments || {})) {
      if (count > 0) seen.add(normalizeEnvironment(env));
    }
  }
  return [...seen].sort(compareEnvironments).map((env) => ({ value: env || 'none', label: environmentLabel(env) }));
}

// ─── project and assignment forms ────────────────────────────────────────────

const PROJECT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]*$/;
const ENVIRONMENT_RE = /^[a-z0-9][a-z0-9._-]*$/;
const MAX_URL = 2048;

export function emptyProjectForm() {
  return {
    name: '',
    description: '',
    tier: '',
    owner_team_id: '',
    runbook_url: '',
    runbook_markdown: '',
    repo_url: '',
    dashboard_url: '',
  };
}

export function projectToForm(project) {
  const form = emptyProjectForm();
  for (const key of Object.keys(form)) {
    const value = project?.[key];
    form[key] = value === null || value === undefined ? '' : value;
  }
  return form;
}

function urlProblem(label, value) {
  const raw = (value || '').trim();
  if (!raw) return '';
  if (raw.length > MAX_URL) return `${label} is too long`;
  if (/\s/.test(raw)) return `${label} must not contain spaces`;
  if (!safeHttpUrl(raw)) return `${label} must be an http or https link without a user name or password`;
  return '';
}

// validateProjectForm mirrors the server's rules so most mistakes are caught
// before a request is sent; the server still has the last word.
export function validateProjectForm(form) {
  const errors = {};
  const name = (form.name || '').trim();
  if (!name) errors.name = 'Name is required';
  else if (name.length > 64 || !PROJECT_NAME_RE.test(name)) errors.name = 'Use up to 64 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit';
  if ((form.description || '').trim().length > 500) errors.description = 'Description can be at most 500 characters';
  if (!PROJECT_TIERS.includes(form.tier || '')) errors.tier = 'Choose a tier from the list';
  if (new TextEncoder().encode(form.runbook_markdown || '').length > 20000) errors.runbook_markdown = 'Runbook notes can be at most 20,000 bytes';
  for (const [key, label] of [['runbook_url', 'Runbook link'], ['repo_url', 'Repository link'], ['dashboard_url', 'Dashboard link']]) {
    const problem = urlProblem(label, form[key]);
    if (problem) errors[key] = problem;
  }
  return errors;
}

// projectFormToBody builds the request body for POST/PUT /api/projects.
export function projectFormToBody(form) {
  const teamId = Number(form.owner_team_id);
  return {
    name: (form.name || '').trim(),
    description: (form.description || '').trim(),
    tier: form.tier || '',
    owner_team_id: Number.isInteger(teamId) && teamId > 0 ? teamId : null,
    runbook_url: (form.runbook_url || '').trim(),
    runbook_markdown: form.runbook_markdown || '',
    repo_url: (form.repo_url || '').trim(),
    dashboard_url: (form.dashboard_url || '').trim(),
  };
}

// validateEnvironment checks a hand-typed environment name (already
// normalised); the empty string means "no environment".
export function validateEnvironment(value) {
  const env = normalizeEnvironment(value);
  if (!env) return '';
  if (env.length > 32 || !ENVIRONMENT_RE.test(env)) return 'Use lower-case letters, digits, dots, dashes or underscores (up to 32 characters)';
  return '';
}

function positiveId(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
}

// assignmentBody builds the request body for PUT /api/resources/assignment.
// Sending no project, environment and owner clears the manual assignment.
export function assignmentBody({ kind = 'container', name, nodeId = '', projectId = '', environment = '', ownerTeamId = '' }) {
  return {
    kind,
    name,
    node_id: nodeId || '',
    project_id: positiveId(projectId),
    environment: normalizeEnvironment(environment),
    owner_team_id: positiveId(ownerTeamId),
  };
}

// assignedFields reads which fields of a resolved ownership came from a manual
// assignment, so an edit form starts from the overrides and does not turn
// label-derived values into overrides by accident.
export function assignedFields(ownership) {
  const sources = ownership?.sources || {};
  return {
    projectId: sources.project === 'assignment' && ownership.project_id ? ownership.project_id : '',
    environment: sources.environment === 'assignment' ? ownership.environment || '' : '',
    ownerTeamId: sources.owner === 'assignment' && ownership.owner_team_id ? ownership.owner_team_id : '',
  };
}

const SOURCE_LABELS = {
  assignment: 'Set by an administrator',
  label: 'From a lighthouse.* label',
  compose: 'From the Compose project',
  name: 'From the container name',
  project: "From the project's owner team",
  none: 'Not assigned',
};

export function sourceLabel(source) {
  return SOURCE_LABELS[source] ?? SOURCE_LABELS.none;
}

// ownershipIsEmpty is true when nothing is known about who owns a resource.
export function ownershipIsEmpty(ownership) {
  return !ownership || (!ownership.project && !ownership.environment && !ownership.owner_team);
}

// nodesForName lists the nodes that have a container of that name, so the
// explainer can ask which one is meant when a hub has several.
export function nodesForName(containers, name) {
  const nodes = new Set();
  for (const c of containers || []) {
    if (c.name === name) nodes.add(c.node_id || '');
  }
  return [...nodes].sort();
}

// assignmentNodeId is the node an ownership lookup or override is tied to. Only
// a hub has several nodes to tell apart; elsewhere the override applies to the
// container wherever it runs, so it survives the node being renamed.
export function assignmentNodeId(nodeId, isHub) {
  return isHub ? nodeId || '' : '';
}

// ─── access explainer ────────────────────────────────────────────────────────

const REASON_GLYPHS = { pass: '✓', fail: '✕', info: 'i', skip: '–' };
const REASON_LABELS = { pass: 'Requirement met', fail: 'Requirement not met', info: 'Note', skip: 'Does not apply' };

export function reasonGlyph(status) {
  return REASON_GLYPHS[status] ?? REASON_GLYPHS.info;
}

export function reasonLabel(status) {
  return REASON_LABELS[status] ?? REASON_LABELS.info;
}

export function reasonClass(status) {
  return `reason-${REASON_GLYPHS[status] ? status : 'info'}`;
}

// decidingReason is the first requirement a denied capability fails.
export function decidingReason(capability) {
  return (capability?.reasons || []).find((r) => r.status === 'fail') || null;
}

export function allowedCounts(capabilities) {
  const list = capabilities || [];
  const allowed = list.filter((c) => c.allowed).length;
  return { allowed, denied: list.length - allowed, total: list.length };
}

// normalizeExplanation fills the lists the server sends as null when they are
// empty (an account with no warnings gets `"warnings": null`), so the page
// never has to guard each one.
export function normalizeExplanation(data) {
  return {
    ...data,
    warnings: data?.warnings || [],
    patterns: data?.patterns || [],
    capabilities: data?.capabilities || [],
  };
}

// explainHeadline is the one-line answer above the reason trees.
export function explainHeadline(explanation) {
  if (!explanation?.user || !explanation?.container) return '';
  const { allowed, total } = allowedCounts(explanation.capabilities);
  const where = explanation.container.is_remote && explanation.container.node_id ? ` on ${explanation.container.node_id}` : '';
  return `${explanation.user.username} can do ${allowed} of ${total} things with ${explanation.container.name}${where}`;
}

// defaultOpenCapabilities opens the denied capabilities, which are the ones an
// administrator asks "why not?" about.
export function defaultOpenCapabilities(capabilities) {
  return Object.fromEntries((capabilities || []).filter((c) => !c.allowed).map((c) => [c.capability, true]));
}

export function patternSourceLabel(source, teamName = '') {
  if (source === 'team') return teamName ? `team ${teamName}` : 'team';
  if (source === 'user') return 'account';
  return 'default';
}

// ─── pattern simulator ───────────────────────────────────────────────────────

export const MAX_PATTERN_TEXT = 8192;
export const MAX_PATTERNS = 100;

// splitPatterns reads a pattern list the way the server does: comma separated,
// blanks ignored.
export function splitPatterns(text) {
  return String(text ?? '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
}

// validatePatternText returns a message when the list is too big to simulate.
export function validatePatternText(text) {
  const value = String(text ?? '');
  if (value.length > MAX_PATTERN_TEXT) return `Pattern lists can be at most ${MAX_PATTERN_TEXT} characters`;
  if (splitPatterns(value).length > MAX_PATTERNS) return `At most ${MAX_PATTERNS} patterns can be simulated at once`;
  return '';
}

export function buildSimulateBody({ text, restricted, teamId }) {
  const body = { allowed_containers: String(text ?? ''), is_restricted_access: !!restricted };
  const team = positiveId(teamId);
  if (team) body.team_id = team;
  return body;
}

export function lintClass(severity) {
  return severity === 'warn' ? 'badge-warning' : 'badge-dim';
}

export function lintLabel(severity) {
  return severity === 'warn' ? 'Warning' : 'Note';
}

const containerKey = (c) => `${c.node_id || ''}/${c.name}`;

// diffAccess compares what two pattern lists let an account see. The lists the
// server sends are capped, so the result says when it is only approximate.
export function diffAccess(before, after) {
  const was = new Set((before?.matched || []).map(containerKey));
  const will = new Set((after?.matched || []).map(containerKey));
  const gained = (after?.matched || []).filter((c) => !was.has(containerKey(c)));
  const lost = (before?.matched || []).filter((c) => !will.has(containerKey(c)));
  const approximate =
    (before?.matched_count ?? 0) > (before?.matched || []).length || (after?.matched_count ?? 0) > (after?.matched || []).length;
  return { gained, lost, unchanged: (after?.matched || []).length - gained.length, approximate };
}

// simulationSummary is the sentence above the matched/unmatched lists.
export function simulationSummary(result) {
  if (!result) return '';
  if (result.unrestricted) return 'This account would see every container (it is not restricted).';
  const matched = result.matched_count ?? 0;
  const total = matched + (result.unmatched_count ?? 0) + (result.hidden_count ?? 0);
  const base = `${matched} of ${total} containers would be visible`;
  const hidden = result.hidden_count ?? 0;
  if (!hidden) return base;
  return `${base}; ${hidden} matching ${hidden === 1 ? 'container is' : 'containers are'} hidden by EXCLUDE_CONTAINERS`;
}
