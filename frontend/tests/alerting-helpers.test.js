import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MEM_UNITS,
  NEW_CHANNEL_FLAGS,
  alertTypeLabel,
  anyChannelEnabled,
  buildSilenceRequest,
  channelChanges,
  channelInitialValues,
  channelMissing,
  defaultMemUnit,
  deliveryBadgeClass,
  deliveryTarget,
  extraEventTokens,
  incidentStatusClass,
  incidentWhere,
  isSuppressed,
  isSystemPattern,
  joinEventTypes,
  memUnitOf,
  metricChips,
  parseLabelLines,
  ruleFormFields,
  silenceBadgeClass,
  silenceState,
  silenceSummary,
  silenceTiming,
  spanText,
  testOutcome,
  timelineLabel,
  validateRuleExtras,
} from '../src/features/alerting/helpers.js';

// ── Rules ────────────────────────────────────────────────────────────────────

test('a rule for "system" is recognised the way the server recognises it', () => {
  const expected = {
    system: true, '^system$': true, ' system ': true, '^system': true,
    '.*': false, systemd: false, 'sys.*': false, '^web$': false, '': false,
  };
  for (const [pattern, want] of Object.entries(expected)) assert.equal(isSystemPattern(pattern), want, pattern);
  assert.equal(isSystemPattern(undefined), false);
});

test('a memory threshold without a unit is classified like the migration does', () => {
  assert.equal(defaultMemUnit('.*', 512), 'mb');
  assert.equal(defaultMemUnit('^web$', 80), 'percent');
  assert.equal(defaultMemUnit('.*', 100), 'percent');
  assert.equal(defaultMemUnit('.*', 101), 'mb');
  assert.equal(defaultMemUnit('system', 512), 'percent', 'host rules are always percentages');
  assert.deepEqual(MEM_UNITS.map((u) => u.value), ['mb', 'percent']);
});

test('an explicit unit wins, an empty or unknown one falls back to the classification', () => {
  assert.equal(memUnitOf({ metric_mem_unit: 'mb', container_pattern: 'system', metric_mem_threshold: 50 }), 'mb');
  assert.equal(memUnitOf({ metric_mem_unit: 'percent', container_pattern: '.*', metric_mem_threshold: 900 }), 'percent');
  assert.equal(memUnitOf({ metric_mem_unit: '', container_pattern: '.*', metric_mem_threshold: 900 }), 'mb');
  assert.equal(memUnitOf({ metric_mem_unit: 'gigabytes', container_pattern: '.*', metric_mem_threshold: 50 }), 'percent');
  assert.equal(memUnitOf(null), 'percent');
});

test('metric chips show the unit, the disk threshold and the exit filter only where they apply', () => {
  const rule = {
    metric_cpu_threshold: 85, metric_mem_threshold: 512, metric_mem_unit: 'mb', metric_storage_threshold: 90,
    event_types: 'die,oom', exit_code_filter: 'nonzero', container_pattern: '.*',
  };
  assert.deepEqual(
    metricChips(rule).map((c) => c.text),
    ['CPU > 85%', 'Mem > 512 MB', 'Disk > 90%', 'Exit code ≠ 0'],
  );
  assert.deepEqual(metricChips({ ...rule, metric_mem_unit: 'percent', metric_mem_threshold: 90 }).map((c) => c.text)[1], 'Mem > 90%');
  assert.equal(metricChips({ ...rule, event_types: 'oom' }).some((c) => c.key === 'exit'), false, 'the filter only affects die events');
  assert.equal(metricChips({ ...rule, exit_code_filter: 'any' }).some((c) => c.key === 'exit'), false);
  assert.deepEqual(metricChips({ container_pattern: '.*', event_types: 'die' }), []);
});

test('event types the editor has no checkbox for survive a save', () => {
  const known = ['die', 'oom', 'health_status'];
  const original = 'health_status: unhealthy,unhealthy, die ,node_offline';
  const extras = extraEventTokens(original, known);
  assert.deepEqual(extras, ['health_status: unhealthy', 'unhealthy', 'node_offline']);
  assert.equal(joinEventTypes({ die: true, oom: false, health_status: false }, extras), 'die,health_status: unhealthy,unhealthy,node_offline');
  assert.equal(joinEventTypes({ die: true, oom: true }, ['oom']), 'die,oom', 'no duplicates');
  assert.equal(joinEventTypes({}, []), '');
  assert.deepEqual(extraEventTokens('', known), []);
});

test('the rule form posts the v2 fields explicitly', () => {
  const form = {
    container_pattern: 'system', metric_mem_threshold: 90, metric_mem_unit: '', metric_storage_threshold: '85.9',
    exit_code_filter: 'nonzero', enable_ntfy: true, enable_discord: false,
  };
  assert.deepEqual(ruleFormFields(form), {
    metric_mem_unit: 'percent',
    metric_storage_threshold: '85',
    exit_code_filter: 'nonzero',
    enable_ntfy: 'true',
    enable_telegram: 'false',
    enable_discord: 'false',
    enable_pushover: 'false',
  });
  assert.equal(ruleFormFields({ ...form, exit_code_filter: 'bogus' }).exit_code_filter, 'any');
  assert.equal(ruleFormFields({ container_pattern: '.*', metric_mem_threshold: 512 }).metric_mem_unit, 'mb');
});

test('the form refuses what the server would refuse', () => {
  const ok = { container_pattern: '.*', metric_mem_threshold: 512, metric_mem_unit: 'mb', metric_storage_threshold: 0 };
  assert.equal(validateRuleExtras(ok), '');
  assert.match(validateRuleExtras({ ...ok, metric_mem_unit: 'percent' }), /cannot be above 100/);
  assert.match(validateRuleExtras({ ...ok, metric_mem_threshold: -1 }), /negative/);
  assert.match(validateRuleExtras({ ...ok, metric_storage_threshold: 101 }), /between 0 and 100/);
  assert.match(validateRuleExtras({ ...ok, metric_storage_threshold: -5 }), /between 0 and 100/);
  assert.equal(validateRuleExtras({ ...ok, metric_mem_threshold: '' }), '', 'an empty field is 0, which disables the check');
  assert.equal(validateRuleExtras({ container_pattern: 'system', metric_mem_threshold: 90 }), '');
});

test('a rule needs one channel, and any of the four new ones counts', () => {
  assert.equal(anyChannelEnabled({}), false);
  assert.equal(anyChannelEnabled({ enable_email: true }), true);
  for (const c of NEW_CHANNEL_FLAGS) assert.equal(anyChannelEnabled({ [c.flag]: true }), true, c.flag);
  assert.deepEqual(NEW_CHANNEL_FLAGS.map((c) => c.id), ['ntfy', 'telegram', 'discord', 'pushover']);
});

// ── History ──────────────────────────────────────────────────────────────────

test('history rows get a label for every type the engine records', () => {
  assert.equal(alertTypeLabel('event'), '⚡ Event');
  assert.equal(alertTypeLabel('log'), '📄 Log Match');
  assert.equal(alertTypeLabel('recovery'), '✅ Recovery');
  assert.equal(alertTypeLabel('metric_storage'), '💾 Disk');
  assert.equal(alertTypeLabel('something_new'), 'something_new');
  assert.equal(alertTypeLabel(''), 'Alert');
});

test('suppressed alerts are told apart from delivered and failed ones', () => {
  assert.equal(isSuppressed({ delivery_status: 'suppressed (maintenance window)' }), true);
  assert.equal(isSuppressed({ delivery_status: 'suppressed (silence #3: deploy)' }), true);
  assert.equal(isSuppressed({ delivery_status: 'slack Success' }), false);
  assert.equal(isSuppressed({}), false);
  assert.equal(isSuppressed(null), false);
  assert.equal(deliveryBadgeClass('delivered'), 'badge-success');
  assert.equal(deliveryBadgeClass('failed'), 'badge-error');
  assert.equal(deliveryBadgeClass('skipped'), 'badge-dim');
  assert.equal(deliveryTarget({ channel: 'slack', target_label: 'hooks.slack.com' }), 'slack · hooks.slack.com');
  assert.equal(deliveryTarget({ channel: 'email', target_label: '' }), 'email');
});

// ── Incidents ────────────────────────────────────────────────────────────────

test('incident statuses, timeline kinds and locations read well', () => {
  assert.equal(incidentStatusClass('open'), 'badge-error');
  assert.equal(incidentStatusClass('acknowledged'), 'badge-warning');
  assert.equal(incidentStatusClass('resolved'), 'badge-success');
  assert.equal(incidentStatusClass('weird'), 'badge-dim');
  assert.equal(timelineLabel('recovery'), 'Recovered');
  assert.equal(timelineLabel('ack'), 'Acknowledged');
  assert.equal(timelineLabel('other'), 'other');
  assert.equal(incidentWhere({ container_name: 'web', node_id: '' }), 'web');
  assert.equal(incidentWhere({ container_name: 'web', node_id: 'edge-1' }), 'web @ edge-1');
  assert.equal(incidentWhere({ container_name: 'web', node_id: 'host-1' }, false), 'web', 'a standalone install does not name its only node');
});

// ── Silences ─────────────────────────────────────────────────────────────────

test('label lines become a matcher and bad lines are explained', () => {
  assert.deepEqual(parseLabelLines('env=prod\n  team = billing \n\n'), { labels: { env: 'prod', team: 'billing' }, error: '' });
  assert.deepEqual(parseLabelLines(''), { labels: {}, error: '' });
  assert.deepEqual(parseLabelLines('a=b=c').labels, { a: 'b=c' }, 'only the first = splits');
  assert.match(parseLabelLines('novalue').error, /key=value/);
  assert.match(parseLabelLines('=x').error, /key=value/);
  const many = Array.from({ length: 9 }, (_, i) => `k${i}=v`).join('\n');
  assert.match(parseLabelLines(many).error, /at most 8/);
});

test('a silence request is built from the form, trimmed, or refused with a reason', () => {
  const form = { name: ' Deploy ', container: ' ^web$ ', rule_ids: [3], rule_name: '', node_id: '', labels: 'env=prod', duration_minutes: 60, reason: ' rolling out ' };
  assert.deepEqual(buildSilenceRequest(form), {
    body: {
      name: 'Deploy',
      matcher: { rule_ids: [3], container: '^web$', labels: { env: 'prod' } },
      duration_minutes: 60,
      reason: 'rolling out',
    },
    error: '',
  });
  assert.match(buildSilenceRequest({ ...form, name: '  ' }).error, /name/);
  assert.match(buildSilenceRequest({ name: 'x', duration_minutes: 60 }).error, /Choose what to silence/);
  assert.match(buildSilenceRequest({ ...form, duration_minutes: 0 }).error, /how long/);
  assert.match(buildSilenceRequest({ ...form, duration_minutes: 43201 }).error, /how long/);
  assert.match(buildSilenceRequest({ ...form, duration_minutes: 1.5 }).error, /how long/);
  assert.match(buildSilenceRequest({ ...form, labels: 'bad' }).error, /key=value/);
  assert.equal(buildSilenceRequest({ ...form, duration_minutes: 43200 }).error, '');
  assert.equal(buildSilenceRequest(form).body.matcher.rule_name, undefined, 'empty fields are left out');
});

test('a silence is active, scheduled or ended, and says how long is left', () => {
  const now = Date.parse('2026-06-10T12:00:00Z');
  const active = { starts_at: '2026-06-10T11:00:00Z', ends_at: '2026-06-10T13:05:00Z' };
  const pending = { starts_at: '2026-06-10T12:30:00Z', ends_at: '2026-06-10T14:00:00Z' };
  const over = { starts_at: '2026-06-10T09:00:00Z', ends_at: '2026-06-10T11:00:00Z' };
  assert.equal(silenceState(active, now), 'active');
  assert.equal(silenceState(pending, now), 'pending');
  assert.equal(silenceState(over, now), 'expired');
  assert.equal(silenceState({ starts_at: 'x', ends_at: 'garbage' }, now), 'expired');
  assert.equal(silenceTiming(active, now), '1h 5m left');
  assert.equal(silenceTiming(pending, now), 'Starts in 30m');
  assert.equal(silenceTiming(over, now), 'Ended');
  assert.equal(silenceBadgeClass('active'), 'badge-warning');
  assert.equal(silenceBadgeClass('expired'), 'badge-dim');
});

test('spans of time read as minutes, hours or days', () => {
  assert.equal(spanText(0), 'under a minute');
  assert.equal(spanText(20_000), 'under a minute');
  assert.equal(spanText(NaN), 'under a minute');
  assert.equal(spanText(-5000), 'under a minute');
  assert.equal(spanText(45 * 60_000), '45m');
  assert.equal(spanText(2 * 3600_000), '2h');
  assert.equal(spanText(5 * 3600_000 + 20 * 60_000), '5h 20m');
  assert.equal(spanText(47 * 3600_000), '47h');
  assert.equal(spanText(6 * 86_400_000 + 4 * 3600_000), '6d 4h');
  assert.equal(spanText(30 * 86_400_000), '30d');
});

test('a silence summary lists everything it matches, using rule names where known', () => {
  const matcher = { rule_ids: [3, 9], rule_name: 'crash', container: '^web$', node_id: 'edge-1', labels: { env: 'prod' } };
  assert.deepEqual(silenceSummary(matcher, { 3: 'Container Crash' }), [
    'rule: Container Crash',
    'rule: #9',
    'rule name ~ crash',
    'container ~ ^web$',
    'node: edge-1',
    'label env=prod',
  ]);
  assert.deepEqual(silenceSummary({}), []);
  assert.deepEqual(silenceSummary(null), []);
});

// ── Channels ─────────────────────────────────────────────────────────────────

const telegram = {
  id: 'telegram',
  fields: [
    { name: 'token', label: 'Bot token', secret: true, required: true, has_value: true },
    { name: 'chat_id', label: 'Chat ID', required: true, has_value: true, value: '-100123' },
  ],
};
const ntfy = {
  id: 'ntfy',
  fields: [
    { name: 'server', label: 'Server', has_value: false },
    { name: 'topic', label: 'Topic', secret: true, required: true, has_value: false },
  ],
};

test('secrets are never prefilled, plain values are', () => {
  assert.deepEqual(channelInitialValues(telegram), { token: '', chat_id: '-100123' });
  assert.deepEqual(channelInitialValues(ntfy), { server: '', topic: '' });
  assert.deepEqual(channelInitialValues({}), {});
});

test('saving sends typed secrets and changed plain fields only', () => {
  assert.deepEqual(channelChanges(telegram, { token: '', chat_id: '-100123' }), {}, 'nothing changed');
  assert.deepEqual(channelChanges(telegram, { token: '  123456:AAAA  ', chat_id: '-100123' }), { token: '123456:AAAA' });
  assert.deepEqual(channelChanges(telegram, { token: '', chat_id: '@alerts' }), { chat_id: '@alerts' });
  assert.deepEqual(channelChanges(telegram, { token: '', chat_id: '' }), { chat_id: '' }, 'emptying a plain field clears it');
  assert.deepEqual(channelChanges(ntfy, { server: '', topic: '' }), {}, 'an untouched empty field is not sent');
});

test('a required field must be stored or typed', () => {
  assert.deepEqual(channelMissing(telegram, { token: '', chat_id: '-100123' }), []);
  assert.deepEqual(channelMissing(ntfy, { server: '', topic: '' }), ['Topic']);
  assert.deepEqual(channelMissing(ntfy, { server: '', topic: 'my-topic' }), []);
  assert.deepEqual(channelMissing(ntfy, { server: '', topic: '   ' }), ['Topic']);
});

test('the outcome of a channel test is a sentence for the screen', () => {
  assert.deepEqual(testOutcome({ ok: true, data: { ok: true, target: 'ntfy.sh' } }), { ok: true, text: 'Test message delivered to ntfy.sh.' });
  assert.deepEqual(testOutcome({ ok: true, data: {} }), { ok: true, text: 'Test message delivered.' });
  assert.deepEqual(testOutcome({ ok: false, error: 'channel is not configured: no webhook URL configured' }), {
    ok: false,
    text: 'channel is not configured: no webhook URL configured',
  });
  assert.equal(testOutcome({ ok: false, error: '' }).text, 'The test failed.');
});
