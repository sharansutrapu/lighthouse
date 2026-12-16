// Pure helpers behind the alerting screens (rules, history, incidents, silences,
// channels). Nothing here touches Vue or the browser, so it is tested with
// `node --test` (frontend/tests/alerting-*.test.js).

// ── Rules ────────────────────────────────────────────────────────────────────

export const MEM_UNITS = [
  { value: 'mb', label: 'MB' },
  { value: 'percent', label: '% of limit' },
];

// isSystemPattern mirrors the server: a rule whose container pattern is
// "system" watches the host itself instead of containers.
export function isSystemPattern(pattern) {
  let p = String(pattern ?? '').trim();
  if (p.startsWith('^')) p = p.slice(1);
  if (p.endsWith('$')) p = p.slice(0, -1);
  return p === 'system';
}

// defaultMemUnit is how the server reads a memory threshold that has no unit:
// host rules are percentages and a container rule above 100 can only be MB.
export function defaultMemUnit(pattern, threshold) {
  if (isSystemPattern(pattern)) return 'percent';
  return Number(threshold) > 100 ? 'mb' : 'percent';
}

// memUnitOf is the unit a rule's memory threshold is expressed in.
export function memUnitOf(rule) {
  const unit = rule?.metric_mem_unit;
  if (unit === 'mb' || unit === 'percent') return unit;
  return defaultMemUnit(rule?.container_pattern, rule?.metric_mem_threshold);
}

export function splitEvents(eventTypes) {
  return String(eventTypes ?? '')
    .split(',')
    .map((e) => e.trim())
    .filter(Boolean);
}

// metricChips lists the thresholds and filters of a rule as short labels.
export function metricChips(rule) {
  const chips = [];
  if (rule.metric_cpu_threshold > 0) chips.push({ key: 'cpu', text: `CPU > ${rule.metric_cpu_threshold}%` });
  if (rule.metric_mem_threshold > 0) {
    const unit = memUnitOf(rule) === 'mb' ? ' MB' : '%';
    chips.push({ key: 'mem', text: `Mem > ${rule.metric_mem_threshold}${unit}` });
  }
  if (rule.metric_storage_threshold > 0) chips.push({ key: 'storage', text: `Disk > ${rule.metric_storage_threshold}%` });
  if (rule.exit_code_filter === 'nonzero' && splitEvents(rule.event_types).includes('die')) {
    chips.push({ key: 'exit', text: 'Exit code ≠ 0' });
  }
  return chips;
}

// extraEventTokens are the event types of a rule that the editor has no
// checkbox for (for example "health_status: unhealthy"). The editor keeps them
// so saving a rule never silently drops part of what it listens to.
export function extraEventTokens(eventTypes, known) {
  const knownSet = new Set(known);
  return splitEvents(eventTypes).filter((e) => !knownSet.has(e));
}

// joinEventTypes builds the event_types string from the ticked events and the
// tokens the editor preserved.
export function joinEventTypes(events, extras = []) {
  const ticked = Object.entries(events)
    .filter(([, on]) => on)
    .map(([name]) => name);
  return [...new Set([...ticked, ...extras])].join(',');
}

// ruleFormFields are the rule fields alerting v2 added, in the shape the
// create/update form posts them. An empty memory unit is classified by the
// server, so it is always sent explicitly.
export function ruleFormFields(form) {
  const fields = {
    metric_mem_unit: form.metric_mem_unit || defaultMemUnit(form.container_pattern, form.metric_mem_threshold),
    metric_storage_threshold: String(Math.trunc(Number(form.metric_storage_threshold) || 0)),
    exit_code_filter: form.exit_code_filter === 'nonzero' ? 'nonzero' : 'any',
  };
  for (const channel of NEW_CHANNEL_FLAGS) fields[channel.flag] = String(!!form[channel.flag]);
  return fields;
}

// validateRuleExtras checks what the server would refuse, so the form can say
// so before the request is sent. It returns a message or ''.
export function validateRuleExtras(form) {
  const mem = Number(form.metric_mem_threshold) || 0;
  if (mem < 0) return 'Memory threshold must not be negative.';
  const unit = form.metric_mem_unit || defaultMemUnit(form.container_pattern, mem);
  if (unit === 'percent' && mem > 100) return 'A memory threshold in % cannot be above 100.';
  const disk = Number(form.metric_storage_threshold) || 0;
  if (disk < 0 || disk > 100) return 'Disk threshold must be between 0 and 100%.';
  return '';
}

// The native channels a rule can switch on, beside the webhook and email ones.
export const NEW_CHANNEL_FLAGS = [
  { flag: 'enable_ntfy', id: 'ntfy', label: 'ntfy' },
  { flag: 'enable_telegram', id: 'telegram', label: 'Telegram' },
  { flag: 'enable_discord', id: 'discord', label: 'Discord' },
  { flag: 'enable_pushover', id: 'pushover', label: 'Pushover' },
];

// anyChannelEnabled is true when a form or a bulk selection sends somewhere.
export function anyChannelEnabled(form) {
  return [
    'enable_slack',
    'enable_msteams',
    'enable_gchat',
    'enable_generic_webhook',
    'enable_email',
    ...NEW_CHANNEL_FLAGS.map((c) => c.flag),
  ].some((flag) => !!form[flag]);
}

// ── History ──────────────────────────────────────────────────────────────────

const ALERT_TYPE_LABELS = {
  event: '⚡ Event',
  log: '📄 Log Match',
  recovery: '✅ Recovery',
  metric_cpu: '📈 CPU',
  metric_mem: '📈 Memory',
  metric_storage: '💾 Disk',
};

export function alertTypeLabel(type) {
  return ALERT_TYPE_LABELS[type] || type || 'Alert';
}

// isSuppressed tells whether an alert was recorded but deliberately not sent
// (a maintenance window or a silence).
export function isSuppressed(entry) {
  return String(entry?.delivery_status ?? '').startsWith('suppressed');
}

export function deliveryBadgeClass(status) {
  if (status === 'delivered') return 'badge-success';
  if (status === 'failed') return 'badge-error';
  return 'badge-dim';
}

// deliveryTarget is what the delivery list shows for one destination: the
// channel and, when there is one, the host it went to.
export function deliveryTarget(delivery) {
  return delivery.target_label ? `${delivery.channel} · ${delivery.target_label}` : delivery.channel;
}

// ── Incidents ────────────────────────────────────────────────────────────────

export const INCIDENT_FILTERS = [
  { id: 'active', label: 'Active' },
  { id: 'resolved', label: 'Resolved' },
  { id: 'all', label: 'All' },
];

export function incidentStatusClass(status) {
  if (status === 'open') return 'badge-error';
  if (status === 'acknowledged') return 'badge-warning';
  if (status === 'resolved') return 'badge-success';
  return 'badge-dim';
}

const TIMELINE_LABELS = {
  alert: 'Alert',
  recovery: 'Recovered',
  ack: 'Acknowledged',
  resolve: 'Resolved',
};

export function timelineLabel(kind) {
  return TIMELINE_LABELS[kind] || kind;
}

// incidentWhere names where an incident happened: the container and, on a hub,
// the node (a standalone install has only one, so naming it is noise).
export function incidentWhere(incident, showNode = true) {
  return showNode && incident.node_id ? `${incident.container_name} @ ${incident.node_id}` : incident.container_name;
}

// ── Silences ─────────────────────────────────────────────────────────────────

export const SILENCE_DURATIONS = [
  { minutes: 15, label: '15 minutes' },
  { minutes: 60, label: '1 hour' },
  { minutes: 240, label: '4 hours' },
  { minutes: 720, label: '12 hours' },
  { minutes: 1440, label: '1 day' },
  { minutes: 4320, label: '3 days' },
  { minutes: 10080, label: '7 days' },
  { minutes: 43200, label: '30 days' },
];

export const MAX_SILENCE_MINUTES = 30 * 24 * 60;
const MAX_SILENCE_LABELS = 8;

// parseLabelLines reads "key=value" lines into the label matcher.
export function parseLabelLines(text) {
  const labels = {};
  for (const raw of String(text ?? '').split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const at = line.indexOf('=');
    const key = at > 0 ? line.slice(0, at).trim() : '';
    if (!key || key.length > 128) return { labels: {}, error: `"${line}" is not a label: write key=value, one per line.` };
    labels[key] = line.slice(at + 1).trim();
  }
  if (Object.keys(labels).length > MAX_SILENCE_LABELS) {
    return { labels: {}, error: `Use at most ${MAX_SILENCE_LABELS} labels.` };
  }
  return { labels, error: '' };
}

// buildSilenceRequest turns the silence form into the request body, or an error
// message. Patterns are not compiled here: they are Go regular expressions and
// the server reports a pattern it cannot compile.
export function buildSilenceRequest(form) {
  const name = String(form.name ?? '').trim();
  if (!name) return { error: 'Give the silence a name.' };
  const matcher = {};
  if (form.rule_ids?.length) matcher.rule_ids = [...form.rule_ids];
  const ruleName = String(form.rule_name ?? '').trim();
  if (ruleName) matcher.rule_name = ruleName;
  const container = String(form.container ?? '').trim();
  if (container) matcher.container = container;
  const node = String(form.node_id ?? '').trim();
  if (node) matcher.node_id = node;
  const { labels, error } = parseLabelLines(form.labels);
  if (error) return { error };
  if (Object.keys(labels).length) matcher.labels = labels;
  if (!Object.keys(matcher).length) return { error: 'Choose what to silence: a rule, a container, a node or a label.' };
  const minutes = Number(form.duration_minutes);
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > MAX_SILENCE_MINUTES) {
    return { error: 'Choose how long the silence lasts (up to 30 days).' };
  }
  return {
    body: { name, matcher, duration_minutes: minutes, reason: String(form.reason ?? '').trim() },
    error: '',
  };
}

// silenceState says whether a silence is muting alerts now, has yet to start,
// or is over.
export function silenceState(silence, now = Date.now()) {
  const starts = Date.parse(silence.starts_at);
  const ends = Date.parse(silence.ends_at);
  if (Number.isNaN(ends) || ends <= now) return 'expired';
  if (!Number.isNaN(starts) && starts > now) return 'pending';
  return 'active';
}

// spanText renders a span of time as "under a minute", "45m", "5h 20m" or "6d 4h".
export function spanText(ms) {
  const minutes = Math.round(ms / 60000);
  if (!(minutes >= 1)) return 'under a minute';
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return minutes % 60 ? `${hours}h ${minutes % 60}m` : `${hours}h`;
  const days = Math.floor(hours / 24);
  return hours % 24 ? `${days}d ${hours % 24}h` : `${days}d`;
}

// silenceTiming describes the window of a silence in words.
export function silenceTiming(silence, now = Date.now()) {
  const state = silenceState(silence, now);
  if (state === 'expired') return 'Ended';
  if (state === 'pending') return `Starts in ${spanText(Date.parse(silence.starts_at) - now)}`;
  return `${spanText(Date.parse(silence.ends_at) - now)} left`;
}

export function silenceBadgeClass(state) {
  return state === 'active' ? 'badge-warning' : 'badge-dim';
}

// silenceSummary lists what a silence matches as short labels; ruleNames maps
// rule ids to names where known.
export function silenceSummary(matcher, ruleNames = {}) {
  const parts = [];
  for (const id of matcher?.rule_ids ?? []) parts.push(`rule: ${ruleNames[id] || `#${id}`}`);
  if (matcher?.rule_name) parts.push(`rule name ~ ${matcher.rule_name}`);
  if (matcher?.container) parts.push(`container ~ ${matcher.container}`);
  if (matcher?.node_id) parts.push(`node: ${matcher.node_id}`);
  for (const [key, value] of Object.entries(matcher?.labels ?? {})) parts.push(`label ${key}=${value}`);
  return parts;
}

// ── Channels ─────────────────────────────────────────────────────────────────

// channelInitialValues are the editable values of a native channel: what is
// stored for plain fields, and nothing for secrets, which are never sent back.
export function channelInitialValues(channel) {
  return Object.fromEntries((channel.fields ?? []).map((f) => [f.name, f.secret ? '' : f.value ?? '']));
}

// channelChanges is what to send when saving a channel: a plain field that
// differs from the stored value (empty clears it) and a secret field that was
// typed into. A secret left blank stays as it is.
export function channelChanges(channel, values) {
  const changes = {};
  for (const f of channel.fields ?? []) {
    const typed = String(values[f.name] ?? '').trim();
    if (f.secret) {
      if (typed) changes[f.name] = typed;
    } else if (typed !== (f.value ?? '')) {
      changes[f.name] = typed;
    }
  }
  return changes;
}

// channelMissing names the required fields that are neither stored nor typed.
export function channelMissing(channel, values) {
  return (channel.fields ?? [])
    .filter((f) => f.required && !f.has_value && !String(values[f.name] ?? '').trim())
    .map((f) => f.label);
}

// testOutcome turns the answer of a channel test into a line for the screen.
export function testOutcome(res) {
  if (res.ok) {
    const target = res.data?.target;
    return { ok: true, text: target ? `Test message delivered to ${target}.` : 'Test message delivered.' };
  }
  return { ok: false, text: res.error || 'The test failed.' };
}
