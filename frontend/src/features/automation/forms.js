// Pure helpers behind the automation forms: defaults, validation that mirrors
// the server's rules (the server stays the authority), the request bodies,
// and the sentences and badges the lists show. Nothing here touches Vue or the
// network, so all of it is covered by `node --test`.

import { validateCronExpr, isValidTimezoneName } from './cron.js';

export const LIMITS = {
  name: 100,
  message: 300,
  pattern: 200,
  paramValue: 512,
  minutes: [1, 1440],
  deaths: [2, 50],
  window_minutes: [1, 1440],
  percent: [50, 99],
  cooldown: [30, 86400],
  attempts: [1, 60],
  breaker: [1, 20],
  windowDuration: [1, 10080],
  oneOffDays: 31,
  banner: 300,
};

export const PLACEHOLDERS = ['container', 'node', 'reason'];

export const DEFAULT_GUARDS = { cooldown_seconds: 300, max_attempts_per_hour: 3, breaker_threshold: 3 };

// What each trigger type is about and which tunables it has. The server sends
// the same facts (and the defaults) from /api/automation/triggers; this copy
// lets the forms work, and be tested, without a server.
export const TRIGGER_FALLBACK = {
  unhealthy_for: { target: 'container', fields: ['minutes'], defaults: { minutes: 3 } },
  restart_loop: { target: 'container', fields: ['deaths', 'window_minutes'], defaults: { deaths: 3, window_minutes: 10 } },
  oom: { target: 'container', fields: [], defaults: {} },
  exit_nonzero: { target: 'container', fields: [], defaults: {} },
  disk_high: { target: 'system', fields: ['percent'], defaults: { percent: 85 } },
  node_offline: { target: 'node', fields: ['minutes'], defaults: { minutes: 2 } },
};

export const TRIGGER_FIELDS = {
  minutes: { label: 'Minutes', range: LIMITS.minutes },
  deaths: { label: 'Deaths', range: LIMITS.deaths },
  window_minutes: { label: 'Within (minutes)', range: LIMITS.window_minutes },
  percent: { label: 'Disk usage (%)', range: LIMITS.percent },
};

export const DECISIONS = [
  'fired',
  'dry_run',
  'skipped_cooldown',
  'skipped_maintenance',
  'skipped_scope',
  'breaker_open',
  'denied',
  'failed',
];

const ENV_RE = /^[A-Za-z0-9._-]{1,40}$/;
const NODE_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const PARAM_NAME_RE = /^[a-z][a-z0-9_]{0,39}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;

const toNumber = (value) => (value === '' || value === null || value === undefined ? NaN : Number(value));
const inRange = (value, [low, high]) => Number.isInteger(value) && value >= low && value <= high;

function textProblem(value, max, label) {
  const text = String(value ?? '').trim();
  if ([...text].length > max) return `${label} must be at most ${max} characters.`;
  if (CONTROL_RE.test(text)) return `${label} must not contain control characters.`;
  return '';
}

function nameProblem(name) {
  const text = String(name ?? '').trim();
  if (text === '') return `Give it a name of up to ${LIMITS.name} characters.`;
  return textProblem(text, LIMITS.name, 'The name');
}

export function triggerInfoOf(type, triggers = []) {
  const known = triggers.find((t) => t.type === type);
  const fallback = TRIGGER_FALLBACK[type];
  if (!known && !fallback) return null;
  return {
    type,
    target: known?.target ?? fallback?.target ?? 'container',
    fields: fallback ? fallback.fields : Object.keys(known?.defaults ?? {}),
    defaults: { ...(fallback?.defaults ?? {}), ...(known?.defaults ?? {}) },
    available: known ? known.available !== false : true,
    title: known?.title ?? type,
  };
}

// ─── operation parameters ────────────────────────────────────────────────────

const looksSecret = (name) => /pass|secret|token|key/i.test(name);

// validateParamsTemplate checks the parameter values of a rule: only the three
// placeholders, {{container}} only where the trigger supplies a container.
export function validateParamsTemplate(params, target) {
  for (const [name, raw] of Object.entries(params ?? {})) {
    const value = String(raw ?? '');
    if (!PARAM_NAME_RE.test(name)) return `"${name}" is not a valid parameter name.`;
    if (looksSecret(name)) return `${name} looks like a secret; rules cannot store secrets.`;
    if ([...value].length > LIMITS.paramValue) return `${name} is too long (at most ${LIMITS.paramValue} characters).`;
    if (CONTROL_RE.test(value)) return `${name} must not contain control characters.`;
    const matches = [...value.matchAll(/\{\{([^{}]*)\}\}/g)];
    const opens = (value.match(/\{\{/g) ?? []).length;
    const closes = (value.match(/\}\}/g) ?? []).length;
    if (opens !== matches.length || closes !== matches.length) return `${name}: a {{placeholder}} is not closed.`;
    for (const match of matches) {
      const placeholder = match[1].trim();
      if (!PLACEHOLDERS.includes(placeholder)) {
        return `${name}: unknown placeholder {{${placeholder}}}. Use {{container}}, {{node}} or {{reason}}.`;
      }
      if (placeholder === 'container' && target !== 'container') {
        return `${name}: {{container}} is only available to rules about a container.`;
      }
    }
  }
  return '';
}

export const hasPlaceholder = (value) => /\{\{/.test(String(value ?? ''));

// validateOperationParams checks values against the operation's own parameter
// definitions (required, integers, booleans, enums). With allowPlaceholders
// (rules) a {{placeholder}} stands in for a text value; schedules run with
// fixed values.
export function validateOperationParams(operation, params, { allowPlaceholders = false } = {}) {
  const errors = {};
  for (const p of operation?.params ?? []) {
    const value = String(params?.[p.name] ?? '').trim();
    if (value === '') {
      if (p.required) errors[p.name] = `${p.label || p.name} is required.`;
      continue;
    }
    if (hasPlaceholder(value)) {
      if (!allowPlaceholders) errors[p.name] = 'Placeholders such as {{container}} are only available in automation rules.';
      else if (['int', 'bool', 'enum'].includes(p.type)) errors[p.name] = `${p.label || p.name} needs a fixed value, not a placeholder.`;
      continue;
    }
    if (p.type === 'int' && !/^-?\d+$/.test(value)) errors[p.name] = `${p.label || p.name} must be a whole number.`;
    if (p.type === 'bool' && value !== 'true' && value !== 'false') errors[p.name] = `${p.label || p.name} must be true or false.`;
    if (p.type === 'enum' && !(p.enum ?? []).includes(value)) errors[p.name] = `${p.label || p.name} must be one of ${(p.enum ?? []).join(', ')}.`;
    if ([...value].length > LIMITS.paramValue) errors[p.name] = `${p.label || p.name} is too long.`;
  }
  return errors;
}

// cleanParams drops empty values and trims the rest.
export function cleanParams(params) {
  const out = {};
  for (const [name, value] of Object.entries(params ?? {})) {
    const text = String(value ?? '').trim();
    if (text !== '') out[name] = text;
  }
  return out;
}

// ─── rules ───────────────────────────────────────────────────────────────────

export function blankRuleForm(triggerType = 'unhealthy_for', triggers = []) {
  const info = triggerInfoOf(triggerType, triggers);
  return {
    name: '',
    enabled: true,
    trigger_type: triggerType,
    trigger_params: { ...(info?.defaults ?? {}) },
    scope: { container_regex: '', env: '', node_id: '' },
    action_kind: 'operation',
    op_id: '',
    params: {},
    notify_human: false,
    notify_message: '',
    ...DEFAULT_GUARDS,
    prod_opt_in: false,
  };
}

// ruleFormFrom turns a saved rule, or a template's rule, into form state.
export function ruleFormFrom(source, triggers = []) {
  const form = blankRuleForm(source.trigger_type || 'unhealthy_for', triggers);
  const info = triggerInfoOf(form.trigger_type, triggers);
  return {
    ...form,
    name: source.name ?? '',
    enabled: source.enabled !== false,
    trigger_params: { ...(info?.defaults ?? {}), ...(source.trigger_params ?? {}) },
    scope: { container_regex: source.scope?.container_regex ?? '', env: source.scope?.env ?? '', node_id: source.scope?.node_id ?? '' },
    action_kind: source.op_id ? 'operation' : 'notify',
    op_id: source.op_id ?? '',
    params: { ...(source.params ?? {}) },
    notify_human: !!source.notify_human,
    notify_message: source.notify_message ?? '',
    cooldown_seconds: source.cooldown_seconds || DEFAULT_GUARDS.cooldown_seconds,
    max_attempts_per_hour: source.max_attempts_per_hour || DEFAULT_GUARDS.max_attempts_per_hour,
    breaker_threshold: source.breaker_threshold || DEFAULT_GUARDS.breaker_threshold,
    prod_opt_in: !!source.prod_opt_in,
  };
}

// validateScope checks the scope for what the trigger is about.
export function validateScope(target, scope) {
  const errors = {};
  const node = String(scope?.node_id ?? '').trim();
  if (node !== '' && node !== 'local' && !NODE_RE.test(node)) errors.node_id = 'Use "local" or the id of a connected node.';
  if (target === 'container') {
    const pattern = String(scope?.container_regex ?? '').trim();
    const problem = textProblem(pattern, LIMITS.pattern, 'The container pattern');
    if (problem) errors.container_regex = problem;
    else if (pattern !== '') {
      try {
        new RegExp(pattern);
      } catch {
        errors.container_regex = 'This is not a valid regular expression.';
      }
    }
    const env = String(scope?.env ?? '').trim();
    if (env !== '' && !ENV_RE.test(env)) errors.env = 'Use 1-40 letters, digits, dots, dashes or underscores.';
  } else if (target === 'system' && node !== '' && node !== 'local') {
    errors.node_id = 'Disk rules look at the host LightHouse runs on; leave the node empty.';
  } else if (target === 'node' && node === 'local') {
    errors.node_id = 'Pick a connected node, or leave it empty for all of them.';
  }
  return errors;
}

// validateRuleForm returns { ok, errors } with one message per field.
export function validateRuleForm(form, { triggers = [], operations = [] } = {}) {
  const errors = {};
  const problem = nameProblem(form.name);
  if (problem) errors.name = problem;

  const info = triggerInfoOf(form.trigger_type, triggers);
  if (!info) {
    errors.trigger_type = 'Choose what should trigger the rule.';
  } else {
    if (!info.available) errors.trigger_type = 'This trigger needs LightHouse to run in hub mode.';
    for (const field of info.fields) {
      const meta = TRIGGER_FIELDS[field];
      if (!inRange(toNumber(form.trigger_params?.[field]), meta.range)) {
        errors[field] = `${meta.label} must be a whole number from ${meta.range[0]} to ${meta.range[1]}.`;
      }
    }
    Object.assign(errors, validateScope(info.target, form.scope));
  }

  if (form.action_kind === 'operation') {
    const operation = operations.find((o) => o.id === form.op_id);
    if (!form.op_id) errors.op_id = 'Choose the operation to run.';
    else if (operations.length > 0 && !operation) errors.op_id = 'This operation does not exist.';
    else if (operation && operation.can_run === false) errors.op_id = 'Your account may not run this operation.';
    const templateProblem = validateParamsTemplate(cleanParams(form.params), info?.target);
    if (templateProblem) errors.params = templateProblem;
    if (operation) Object.assign(errors, prefix('param:', validateOperationParams(operation, form.params, { allowPlaceholders: true })));
  }
  const messageProblem = textProblem(form.notify_message, LIMITS.message, 'The message');
  if (messageProblem) errors.notify_message = messageProblem;

  if (!inRange(toNumber(form.cooldown_seconds), LIMITS.cooldown)) {
    errors.cooldown_seconds = `The cooldown must be ${LIMITS.cooldown[0]} to ${LIMITS.cooldown[1]} seconds.`;
  }
  if (!inRange(toNumber(form.max_attempts_per_hour), LIMITS.attempts)) {
    errors.max_attempts_per_hour = `Attempts per hour must be ${LIMITS.attempts[0]} to ${LIMITS.attempts[1]}.`;
  }
  if (!inRange(toNumber(form.breaker_threshold), LIMITS.breaker)) {
    errors.breaker_threshold = `The breaker threshold must be ${LIMITS.breaker[0]} to ${LIMITS.breaker[1]}.`;
  }
  return { ok: Object.keys(errors).length === 0, errors };
}

function prefix(label, errors) {
  return Object.fromEntries(Object.entries(errors).map(([k, v]) => [label + k, v]));
}

// buildRulePayload is the body POST/PUT /api/automation/rules takes.
export function buildRulePayload(form, triggers = []) {
  const info = triggerInfoOf(form.trigger_type, triggers);
  const trigger_params = {};
  for (const field of info?.fields ?? []) trigger_params[field] = Math.trunc(toNumber(form.trigger_params?.[field]));
  const scope = {};
  const container = info?.target === 'container';
  const regex = String(form.scope?.container_regex ?? '').trim();
  const env = String(form.scope?.env ?? '').trim();
  const node = String(form.scope?.node_id ?? '').trim();
  if (container && regex) scope.container_regex = regex;
  if (container && env) scope.env = env;
  if (node) scope.node_id = node;
  const operation = form.action_kind === 'operation';
  return {
    name: String(form.name ?? '').trim(),
    enabled: form.enabled !== false,
    trigger_type: form.trigger_type,
    trigger_params,
    scope,
    op_id: operation ? form.op_id : '',
    params: operation ? cleanParams(form.params) : {},
    notify_human: operation ? !!form.notify_human : true,
    notify_message: String(form.notify_message ?? '').trim(),
    cooldown_seconds: Math.trunc(toNumber(form.cooldown_seconds)),
    max_attempts_per_hour: Math.trunc(toNumber(form.max_attempts_per_hour)),
    breaker_threshold: Math.trunc(toNumber(form.breaker_threshold)),
    prod_opt_in: !!form.prod_opt_in,
  };
}

// ─── sentences and badges ────────────────────────────────────────────────────

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export function triggerPhrase(type, params = {}) {
  switch (type) {
    case 'unhealthy_for':
      return `a container has been unhealthy for ${plural(params.minutes ?? 3, 'minute')}`;
    case 'restart_loop':
      return `a container dies ${plural(params.deaths ?? 3, 'time')} within ${plural(params.window_minutes ?? 10, 'minute')}`;
    case 'oom':
      return 'a container runs out of memory';
    case 'exit_nonzero':
      return 'a container exits with an error';
    case 'disk_high':
      return `the host disk is ${params.percent ?? 85}% full`;
    case 'node_offline':
      return `a node has been offline for ${plural(params.minutes ?? 2, 'minute')}`;
    default:
      return type || 'something happens';
  }
}

export function scopePhrase(scope = {}) {
  const parts = [];
  if (scope.container_regex) parts.push(`names matching ${scope.container_regex}`);
  if (scope.env) parts.push(`environment ${scope.env}`);
  if (scope.node_id) parts.push(scope.node_id === 'local' ? 'this host only' : `node ${scope.node_id}`);
  return parts.join(', ');
}

// ruleSentence: "When a container has been unhealthy for 3 minutes (names matching ^web) → Restart container".
export function ruleSentence(rule, { operations = [] } = {}) {
  const scope = scopePhrase(rule.scope);
  const when = `When ${triggerPhrase(rule.trigger_type, rule.trigger_params)}${scope ? ` (${scope})` : ''}`;
  const parts = [];
  if (rule.op_id) {
    const operation = operations.find((o) => o.id === rule.op_id);
    parts.push(rule.op_title || operation?.title || rule.op_id);
  }
  if (rule.notify_human || !rule.op_id) parts.push('notify a person');
  return `${when} → ${parts.join(' and ')}`;
}

// statusChip is the one-word state of a rule.
export function statusChip(rule) {
  switch (rule.status) {
    case 'breaker_open':
      return { label: 'Breaker open', tone: 'error' };
    case 'disabled':
      return { label: 'Disabled', tone: 'dim' };
    case 'dry_run':
      return { label: 'Dry-run', tone: 'warning' };
    case 'live':
      return { label: 'Live', tone: 'success' };
    default:
      return { label: rule.status || 'Unknown', tone: 'dim' };
  }
}

export const toneClass = (tone) => `badge-${['success', 'warning', 'error'].includes(tone) ? tone : 'dim'}`;

const DECISION_INFO = {
  fired: { label: 'Acted', tone: 'success' },
  would_fire: { label: 'Would act', tone: 'success' },
  dry_run: { label: 'Dry-run', tone: 'dim' },
  skipped_cooldown: { label: 'Cooling down', tone: 'warning' },
  skipped_maintenance: { label: 'Maintenance', tone: 'warning' },
  skipped_scope: { label: 'Out of scope', tone: 'warning' },
  breaker_open: { label: 'Breaker open', tone: 'error' },
  denied: { label: 'Denied', tone: 'error' },
  failed: { label: 'Failed', tone: 'error' },
};

export function decisionInfo(decision) {
  return DECISION_INFO[decision] ?? { label: String(decision || '').replace(/_/g, ' '), tone: 'dim' };
}

const RUN_STATUS_INFO = {
  succeeded: { label: 'Succeeded', tone: 'success' },
  failed: { label: 'Failed', tone: 'error' },
  denied: { label: 'Denied', tone: 'error' },
  blocked: { label: 'Blocked', tone: 'error' },
  skipped: { label: 'Skipped', tone: 'warning' },
  interrupted: { label: 'Interrupted', tone: 'warning' },
  running: { label: 'Running', tone: 'dim' },
  dry_run: { label: 'Dry-run', tone: 'dim' },
};

export function runStatusInfo(status) {
  if (!status) return { label: 'Never run', tone: 'dim' };
  return RUN_STATUS_INFO[status] ?? { label: status, tone: 'dim' };
}

// backtestSummary says in a sentence what a backtest found.
export function backtestSummary(result) {
  if (!result) return '';
  if (!result.supported) return result.approximations?.[0] ?? 'This trigger cannot be replayed.';
  const days = plural(result.days, 'day');
  if (result.would_fire === 0) {
    if (!result.events_considered) {
      return `Over the last ${days} LightHouse found nothing in its history that this rule would have reacted to.`;
    }
    return `Over the last ${days} this rule would not have acted (${plural(result.events_considered, 'matching event')} held back or ignored).`;
  }
  const held = Object.entries(result.skipped ?? {}).filter(([, n]) => n > 0).map(([why, n]) => `${n} held back by ${why}`);
  const containers = result.containers?.length ? ` on ${result.containers.join(', ')}` : '';
  return `Over the last ${days} this rule would have acted ${plural(result.would_fire, 'time')}${containers}${held.length ? `; ${held.join(', ')}` : ''}${result.breaker_would_open ? '; its circuit breaker would have opened' : ''}.`;
}

// ─── schedules ───────────────────────────────────────────────────────────────

export function blankScheduleForm(timezone = 'UTC') {
  return {
    name: '',
    enabled: true,
    cron_expr: '0 3 * * *',
    timezone,
    op_id: '',
    params: {},
    skip_if_unhealthy: false,
    missed_run_policy: 'skip',
    notify_on_failure: true,
  };
}

export function scheduleFormFrom(schedule) {
  return {
    ...blankScheduleForm(schedule.timezone || 'UTC'),
    name: schedule.name ?? '',
    enabled: schedule.enabled !== false,
    cron_expr: schedule.cron_expr ?? '',
    op_id: schedule.op_id ?? '',
    params: { ...(schedule.params ?? {}) },
    skip_if_unhealthy: !!schedule.skip_if_unhealthy,
    missed_run_policy: schedule.missed_run_policy || 'skip',
    notify_on_failure: !!schedule.notify_on_failure,
  };
}

export function validateScheduleForm(form, { operations = [] } = {}) {
  const errors = {};
  const problem = nameProblem(form.name);
  if (problem) errors.name = problem;
  const cron = validateCronExpr(form.cron_expr);
  if (!cron.ok) errors.cron_expr = cron.error;
  if (!isValidTimezoneName(form.timezone)) errors.timezone = 'Choose a time zone such as Europe/Paris or UTC.';
  if (!['skip', 'run_once'].includes(form.missed_run_policy)) errors.missed_run_policy = 'Choose skip or run once.';
  const operation = operations.find((o) => o.id === form.op_id);
  if (!form.op_id) errors.op_id = 'Choose the operation to run.';
  else if (operations.length > 0 && !operation) errors.op_id = 'This operation does not exist.';
  else if (operation && operation.can_run === false) errors.op_id = 'Your account may not run this operation.';
  if (operation) Object.assign(errors, prefix('param:', validateOperationParams(operation, form.params)));
  for (const [name, value] of Object.entries(form.params ?? {})) {
    if (looksSecret(name) && String(value ?? '').trim() !== '') errors.params = `${name} looks like a secret; schedules cannot store secrets.`;
  }
  return { ok: Object.keys(errors).length === 0, errors };
}

export function buildSchedulePayload(form) {
  return {
    name: String(form.name ?? '').trim(),
    enabled: form.enabled !== false,
    cron_expr: String(form.cron_expr ?? '').trim(),
    timezone: String(form.timezone ?? '').trim(),
    op_id: form.op_id,
    params: cleanParams(form.params),
    skip_if_unhealthy: !!form.skip_if_unhealthy,
    missed_run_policy: form.missed_run_policy,
    notify_on_failure: !!form.notify_on_failure,
  };
}

// ─── maintenance windows ─────────────────────────────────────────────────────

const pad2 = (n) => String(n).padStart(2, '0');

// isoToLocalInput renders an instant for <input type="datetime-local"> in the
// browser's own time zone.
export function isoToLocalInput(iso) {
  const d = new Date(iso);
  if (!iso || Number.isNaN(d.getTime())) return '';
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

// localInputToISO is the reverse: the value of a datetime-local input (browser
// local time) as an RFC 3339 instant in UTC.
export function localInputToISO(value) {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(String(value ?? ''))) return '';
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString();
}

export function blankWindowForm(timezone = 'UTC', now = new Date()) {
  const start = new Date(now.getTime() + 60 * 60 * 1000);
  const end = new Date(start.getTime() + 2 * 60 * 60 * 1000);
  return {
    name: '',
    scope_kind: 'all',
    pattern: '',
    timezone,
    recurring: false,
    cron_expr: '0 2 * * 0',
    duration_minutes: 120,
    starts_at: isoToLocalInput(start.toISOString()),
    ends_at: isoToLocalInput(end.toISOString()),
    suppress_alerts: true,
    hold_automation: true,
    hold_updates: false,
    banner: '',
  };
}

export function windowFormFrom(w, timezone = 'UTC') {
  return {
    ...blankWindowForm(w.timezone || timezone),
    name: w.name ?? '',
    scope_kind: w.scope_kind || 'all',
    pattern: w.pattern ?? '',
    recurring: !!w.recurring,
    cron_expr: w.cron_expr || '0 2 * * 0',
    duration_minutes: w.duration_minutes || 120,
    starts_at: w.starts_at ? isoToLocalInput(w.starts_at) : '',
    ends_at: w.ends_at ? isoToLocalInput(w.ends_at) : '',
    suppress_alerts: !!w.suppress_alerts,
    hold_automation: !!w.hold_automation,
    hold_updates: !!w.hold_updates,
    banner: w.banner ?? '',
  };
}

export function validateWindowForm(form, now = new Date()) {
  const errors = {};
  const problem = nameProblem(form.name);
  if (problem) errors.name = problem;
  const bannerProblem = textProblem(form.banner, LIMITS.banner, 'The banner');
  if (bannerProblem) errors.banner = bannerProblem;

  if (form.scope_kind === 'container_pattern') {
    const pattern = String(form.pattern ?? '').trim();
    const patternProblem = pattern === '' ? 'Enter a container pattern.' : textProblem(pattern, LIMITS.pattern, 'The container pattern');
    if (patternProblem) errors.pattern = patternProblem;
    else {
      try {
        new RegExp(pattern);
      } catch {
        errors.pattern = 'This is not a valid regular expression.';
      }
    }
  } else if (form.scope_kind === 'label_env') {
    if (!ENV_RE.test(String(form.pattern ?? '').trim())) errors.pattern = 'Use 1-40 letters, digits, dots, dashes or underscores.';
  } else if (form.scope_kind !== 'all') {
    errors.scope_kind = 'Choose what the window covers.';
  }
  if (!form.suppress_alerts && !form.hold_automation && !form.hold_updates) {
    errors.effects = 'Choose at least one thing the window does: mute alerts, hold automation or hold updates.';
  }

  if (form.recurring) {
    const cron = validateCronExpr(form.cron_expr);
    if (!cron.ok) errors.cron_expr = cron.error;
    if (!isValidTimezoneName(form.timezone)) errors.timezone = 'Choose a time zone such as Europe/Paris or UTC.';
    if (!inRange(toNumber(form.duration_minutes), LIMITS.windowDuration)) {
      errors.duration_minutes = `The duration must be ${LIMITS.windowDuration[0]} to ${LIMITS.windowDuration[1]} minutes.`;
    }
  } else {
    const start = Date.parse(localInputToISO(form.starts_at));
    const end = Date.parse(localInputToISO(form.ends_at));
    if (Number.isNaN(start)) errors.starts_at = 'Choose when the window starts.';
    if (Number.isNaN(end)) errors.ends_at = 'Choose when the window ends.';
    if (!Number.isNaN(start) && !Number.isNaN(end)) {
      if (end <= start) errors.ends_at = 'The window must end after it starts.';
      else if (end - start > LIMITS.oneOffDays * 24 * 3600 * 1000) errors.ends_at = `A one-off window can last at most ${LIMITS.oneOffDays} days.`;
      else if (end <= now.getTime()) errors.ends_at = 'The window has already ended.';
    }
  }
  return { ok: Object.keys(errors).length === 0, errors };
}

export function buildWindowPayload(form) {
  const body = {
    name: String(form.name ?? '').trim(),
    scope_kind: form.scope_kind,
    pattern: form.scope_kind === 'all' ? '' : String(form.pattern ?? '').trim(),
    timezone: String(form.timezone ?? '').trim() || 'UTC',
    recurring: !!form.recurring,
    suppress_alerts: !!form.suppress_alerts,
    hold_automation: !!form.hold_automation,
    hold_updates: !!form.hold_updates,
    banner: String(form.banner ?? '').trim(),
  };
  if (form.recurring) {
    body.cron_expr = String(form.cron_expr ?? '').trim();
    body.duration_minutes = Math.trunc(toNumber(form.duration_minutes));
  } else {
    body.starts_at = localInputToISO(form.starts_at);
    body.ends_at = localInputToISO(form.ends_at);
  }
  return body;
}

// windowState says where a window is in its life: active now, upcoming,
// recurring (between occurrences) or ended.
export function windowState(w, now = Date.now()) {
  if (w.active_now) return 'active';
  if (w.recurring) return 'recurring';
  const end = Date.parse(w.ends_at);
  if (!Number.isNaN(end) && end <= now) return 'ended';
  return 'upcoming';
}

// windowEffects lists what a window does, in words.
export function windowEffects(w) {
  const out = [];
  if (w.suppress_alerts) out.push('Alerts muted');
  if (w.hold_automation) out.push('Automation on hold');
  if (w.hold_updates) out.push('Updates on hold');
  return out;
}

export function windowScopeText(w) {
  // Windows about containers a person cannot see come without their pattern.
  switch (w.scope_kind) {
    case 'container_pattern':
      return w.pattern ? `Containers matching ${w.pattern}` : 'Some of your containers';
    case 'label_env':
      return w.pattern ? `Environment ${w.pattern}` : 'Some of your containers';
    default:
      return 'Everything';
  }
}
