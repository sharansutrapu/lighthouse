import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LIMITS,
  blankRuleForm,
  ruleFormFrom,
  validateParamsTemplate,
  validateOperationParams,
  validateScope,
  validateRuleForm,
  buildRulePayload,
  ruleSentence,
  statusChip,
  toneClass,
  decisionInfo,
  runStatusInfo,
  backtestSummary,
  blankScheduleForm,
  scheduleFormFrom,
  validateScheduleForm,
  buildSchedulePayload,
  isoToLocalInput,
  localInputToISO,
  blankWindowForm,
  windowFormFrom,
  validateWindowForm,
  buildWindowPayload,
  windowState,
  windowEffects,
  windowScopeText,
  triggerPhrase,
} from '../src/features/automation/forms.js';

const restart = {
  id: 'container.restart',
  title: 'Restart container',
  can_run: true,
  params: [{ name: 'container', label: 'Container', type: 'container', required: true }],
};
const prune = { id: 'image.prune_dangling', title: 'Remove dangling images', can_run: true, params: [] };
const removeOp = {
  id: 'container.remove',
  title: 'Remove container',
  can_run: false,
  params: [{ name: 'container', label: 'Container', type: 'container', required: true }, { name: 'force', label: 'Force', type: 'bool' }],
};
const tune = {
  id: 'x.tune',
  title: 'Tune',
  can_run: true,
  params: [
    { name: 'level', label: 'Level', type: 'int', required: true },
    { name: 'mode', label: 'Mode', type: 'enum', enum: ['fast', 'slow'] },
  ],
};
const operations = [restart, prune, removeOp, tune];
const triggers = [
  { type: 'unhealthy_for', target: 'container', defaults: { minutes: 3 }, available: true },
  { type: 'disk_high', target: 'system', defaults: { percent: 85 }, available: true },
  { type: 'node_offline', target: 'node', defaults: { minutes: 2 }, available: false },
];

function goodRule(over = {}) {
  return {
    ...blankRuleForm('unhealthy_for', triggers),
    name: 'heal web',
    op_id: 'container.restart',
    params: { container: '{{container}}' },
    ...over,
  };
}

test('a blank rule form starts with the trigger defaults and the standard guards', () => {
  const form = blankRuleForm('disk_high', triggers);
  assert.deepEqual(form.trigger_params, { percent: 85 });
  assert.equal(form.cooldown_seconds, 300);
  assert.equal(form.max_attempts_per_hour, 3);
  assert.equal(form.breaker_threshold, 3);
  assert.equal(form.prod_opt_in, false);
  assert.equal(form.action_kind, 'operation');
});

test('a good rule validates', () => {
  assert.deepEqual(validateRuleForm(goodRule(), { triggers, operations }), { ok: true, errors: {} });
});

test('rule validation reports each problem against its field', () => {
  const check = (over) => validateRuleForm(goodRule(over), { triggers, operations }).errors;
  assert.ok(check({ name: '  ' }).name);
  assert.ok(check({ name: 'x'.repeat(LIMITS.name + 1) }).name);
  assert.ok(check({ name: 'bad\u0007name' }).name);
  assert.ok(check({ trigger_type: 'cpu_high' }).trigger_type);
  assert.ok(check({ trigger_type: 'node_offline', trigger_params: { minutes: 2 }, op_id: '', action_kind: 'notify' }).trigger_type, 'hub-only trigger without hub mode');
  assert.ok(check({ trigger_params: { minutes: 0 } }).minutes);
  assert.ok(check({ trigger_params: { minutes: 1441 } }).minutes);
  assert.ok(check({ trigger_params: { minutes: '' } }).minutes);
  assert.ok(check({ trigger_params: { minutes: 2.5 } }).minutes);
  assert.ok(check({ trigger_type: 'restart_loop', trigger_params: { deaths: 1, window_minutes: 10 } }).deaths);
  assert.ok(check({ trigger_type: 'disk_high', trigger_params: { percent: 10 }, op_id: 'image.prune_dangling', params: {} }).percent);
  assert.ok(check({ op_id: '' }).op_id);
  assert.ok(check({ op_id: 'container.explode' }).op_id);
  assert.ok(check({ op_id: 'container.remove', params: { container: '{{container}}' } }).op_id, 'an operation the account may not run');
  assert.ok(check({ params: {} })['param:container'], 'a required parameter');
  assert.ok(check({ cooldown_seconds: 5 }).cooldown_seconds);
  assert.ok(check({ cooldown_seconds: 86401 }).cooldown_seconds);
  assert.ok(check({ max_attempts_per_hour: 0 }).max_attempts_per_hour);
  assert.ok(check({ max_attempts_per_hour: 61 }).max_attempts_per_hour);
  assert.ok(check({ breaker_threshold: 21 }).breaker_threshold);
  assert.ok(check({ notify_message: 'm'.repeat(LIMITS.message + 1) }).notify_message);
});

test('a rule can notify without an operation', () => {
  const form = goodRule({ action_kind: 'notify', op_id: '', params: {}, notify_human: true });
  assert.deepEqual(validateRuleForm(form, { triggers, operations }), { ok: true, errors: {} });
});

test('parameter templates allow only the three placeholders', () => {
  assert.equal(validateParamsTemplate({ container: '{{container}}' }, 'container'), '');
  assert.equal(validateParamsTemplate({ container: '{{ container }}', note: 'since {{reason}} on {{node}}' }, 'container'), '');
  assert.equal(validateParamsTemplate({ container: 'web' }, 'system'), '');
  assert.match(validateParamsTemplate({ container: '{{secret}}' }, 'container'), /unknown placeholder/);
  assert.match(validateParamsTemplate({ container: '{{container' }, 'container'), /not closed/);
  assert.match(validateParamsTemplate({ container: 'container}}' }, 'container'), /not closed/);
  assert.match(validateParamsTemplate({ container: '{{container}}' }, 'system'), /only available/);
  assert.match(validateParamsTemplate({ api_token: 'x' }, 'container'), /secret/);
  assert.match(validateParamsTemplate({ Bad: 'x' }, 'container'), /not a valid parameter name/);
  assert.match(validateParamsTemplate({ container: 'x'.repeat(513) }, 'container'), /too long/);
  assert.match(validateParamsTemplate({ container: 'a\u0000b' }, 'container'), /control/);
});

test('operation parameters are checked against their definitions', () => {
  assert.deepEqual(validateOperationParams(tune, { level: '3', mode: 'fast' }), {});
  assert.ok(validateOperationParams(tune, {}).level, 'required');
  assert.ok(validateOperationParams(tune, { level: 'three' }).level);
  assert.ok(validateOperationParams(tune, { level: '3', mode: 'warp' }).mode);
  assert.deepEqual(validateOperationParams(removeOp, { container: 'web', force: 'true' }), {});
  assert.ok(validateOperationParams(removeOp, { container: 'web', force: 'yes' }).force);
  assert.ok(validateOperationParams(restart, { container: '{{container}}' }).container, 'placeholders are for rules only');
  assert.deepEqual(validateOperationParams(restart, { container: '{{container}}' }, { allowPlaceholders: true }), {});
  assert.ok(validateOperationParams(tune, { level: '{{reason}}' }, { allowPlaceholders: true }).level, 'a number cannot be a placeholder');
});

test('scope validation depends on what the trigger is about', () => {
  assert.deepEqual(validateScope('container', { container_regex: '^web', env: 'staging', node_id: 'local' }), {});
  assert.ok(validateScope('container', { container_regex: '(' }).container_regex);
  assert.ok(validateScope('container', { container_regex: 'a'.repeat(201) }).container_regex);
  assert.ok(validateScope('container', { env: 'pr od!' }).env);
  assert.ok(validateScope('container', { node_id: '../x' }).node_id);
  assert.deepEqual(validateScope('system', { node_id: 'local' }), {});
  assert.ok(validateScope('system', { node_id: 'spoke-1' }).node_id);
  assert.ok(validateScope('node', { node_id: 'local' }).node_id);
  assert.deepEqual(validateScope('node', { node_id: 'spoke-1' }), {});
});

test('the rule payload carries only what the trigger uses', () => {
  const payload = buildRulePayload(
    goodRule({
      trigger_params: { minutes: '5', deaths: 9, percent: 99 },
      scope: { container_regex: ' ^web ', env: '', node_id: '' },
      params: { container: '{{container}}', empty: '  ' },
      notify_message: ' hello ',
    }),
    triggers,
  );
  assert.deepEqual(payload, {
    name: 'heal web',
    enabled: true,
    trigger_type: 'unhealthy_for',
    trigger_params: { minutes: 5 },
    scope: { container_regex: '^web' },
    op_id: 'container.restart',
    params: { container: '{{container}}' },
    notify_human: false,
    notify_message: 'hello',
    cooldown_seconds: 300,
    max_attempts_per_hour: 3,
    breaker_threshold: 3,
    prod_opt_in: false,
  });

  const disk = buildRulePayload(
    { ...blankRuleForm('disk_high', triggers), name: 'disk', op_id: 'image.prune_dangling', scope: { container_regex: '^x', env: 'prod', node_id: 'local' } },
    triggers,
  );
  assert.deepEqual(disk.trigger_params, { percent: 85 });
  assert.deepEqual(disk.scope, { node_id: 'local' }, 'container-only scope fields are not sent for a disk rule');

  const notifyOnly = buildRulePayload(goodRule({ action_kind: 'notify', op_id: 'container.restart', params: { container: 'web' } }), triggers);
  assert.equal(notifyOnly.op_id, '');
  assert.deepEqual(notifyOnly.params, {});
  assert.equal(notifyOnly.notify_human, true);
});

test('a saved rule or a template becomes form state and back', () => {
  const template = {
    name: 'Restart after out-of-memory',
    trigger_type: 'oom',
    trigger_params: {},
    scope: {},
    op_id: 'container.restart',
    params: { container: '{{container}}' },
    notify_human: true,
    notify_message: 'raise the limit',
    cooldown_seconds: 300,
    max_attempts_per_hour: 3,
    breaker_threshold: 3,
  };
  const form = ruleFormFrom(template, triggers);
  assert.equal(form.action_kind, 'operation');
  assert.equal(form.notify_human, true);
  assert.equal(form.enabled, true);
  const back = buildRulePayload(form, triggers);
  assert.equal(back.name, template.name);
  assert.equal(back.op_id, 'container.restart');
  assert.equal(back.notify_message, 'raise the limit');

  const notifyOnly = ruleFormFrom({ name: 'escalate', trigger_type: 'restart_loop', op_id: '', notify_human: true, trigger_params: { deaths: 4, window_minutes: 5 } }, triggers);
  assert.equal(notifyOnly.action_kind, 'notify');
  assert.deepEqual(notifyOnly.trigger_params, { deaths: 4, window_minutes: 5 });
  assert.equal(ruleFormFrom({ name: 'off', trigger_type: 'oom', enabled: false }, triggers).enabled, false);
});

test('rules are described in a sentence', () => {
  assert.equal(triggerPhrase('unhealthy_for', { minutes: 1 }), 'a container has been unhealthy for 1 minute');
  assert.equal(triggerPhrase('restart_loop', { deaths: 3, window_minutes: 10 }), 'a container dies 3 times within 10 minutes');
  assert.equal(triggerPhrase('disk_high', { percent: 90 }), 'the host disk is 90% full');
  assert.equal(
    ruleSentence({ trigger_type: 'unhealthy_for', trigger_params: { minutes: 3 }, scope: { container_regex: '^web', env: 'staging' }, op_id: 'container.restart', notify_human: false }, { operations }),
    'When a container has been unhealthy for 3 minutes (names matching ^web, environment staging) → Restart container',
  );
  assert.equal(
    ruleSentence({ trigger_type: 'oom', trigger_params: {}, scope: {}, op_id: 'container.restart', op_title: 'Restart container', notify_human: true }),
    'When a container runs out of memory → Restart container and notify a person',
  );
  assert.equal(ruleSentence({ trigger_type: 'restart_loop', trigger_params: { deaths: 3, window_minutes: 10 }, scope: { node_id: 'local' }, op_id: '' }), 'When a container dies 3 times within 10 minutes (this host only) → notify a person');
});

test('status chips and decision badges', () => {
  assert.deepEqual(statusChip({ status: 'dry_run' }), { label: 'Dry-run', tone: 'warning' });
  assert.deepEqual(statusChip({ status: 'live' }), { label: 'Live', tone: 'success' });
  assert.deepEqual(statusChip({ status: 'breaker_open' }), { label: 'Breaker open', tone: 'error' });
  assert.deepEqual(statusChip({ status: 'disabled' }), { label: 'Disabled', tone: 'dim' });
  assert.equal(statusChip({ status: 'whatever' }).tone, 'dim');
  assert.equal(toneClass('success'), 'badge-success');
  assert.equal(toneClass('mystery'), 'badge-dim');
  for (const d of ['fired', 'dry_run', 'skipped_cooldown', 'skipped_maintenance', 'skipped_scope', 'breaker_open', 'denied', 'failed', 'would_fire']) {
    assert.ok(decisionInfo(d).label, d);
  }
  assert.equal(decisionInfo('fired').tone, 'success');
  assert.equal(decisionInfo('denied').tone, 'error');
  assert.equal(decisionInfo('skipped_cooldown').tone, 'warning');
  assert.equal(decisionInfo('something_new').label, 'something new');
  assert.deepEqual(runStatusInfo(''), { label: 'Never run', tone: 'dim' });
  assert.equal(runStatusInfo('succeeded').tone, 'success');
  assert.equal(runStatusInfo('blocked').tone, 'error');
  assert.equal(runStatusInfo('skipped').tone, 'warning');
});

test('a backtest is summarised honestly', () => {
  assert.match(backtestSummary({ supported: false, approximations: ['No history is stored.'] }), /No history/);
  assert.match(backtestSummary({ supported: true, days: 7, would_fire: 0, events_considered: 0, skipped: {} }), /found nothing in its history/);
  assert.match(backtestSummary({ supported: true, days: 7, would_fire: 0, events_considered: 4, skipped: { cooldown: 4 } }), /would not have acted \(4 matching events held back or ignored\)/);
  const summary = backtestSummary({
    supported: true,
    days: 1,
    would_fire: 3,
    containers: ['db', 'web'],
    skipped: { cooldown: 2, maintenance: 0 },
    breaker_would_open: true,
  });
  assert.match(summary, /last 1 day /);
  assert.match(summary, /3 times on db, web/);
  assert.match(summary, /2 held back by cooldown/);
  assert.doesNotMatch(summary, /maintenance/);
  assert.match(summary, /circuit breaker would have opened/);
  assert.equal(backtestSummary(null), '');
});

test('schedule forms are validated like the server does', () => {
  const good = { ...blankScheduleForm('Europe/Paris'), name: 'nightly restart', op_id: 'container.restart', params: { container: 'web' } };
  assert.deepEqual(validateScheduleForm(good, { operations }), { ok: true, errors: {} });
  const check = (over) => validateScheduleForm({ ...good, ...over }, { operations }).errors;
  assert.ok(check({ name: '' }).name);
  assert.ok(check({ cron_expr: '* * * *' }).cron_expr);
  assert.ok(check({ cron_expr: '' }).cron_expr);
  assert.ok(check({ timezone: 'Mars/Olympus!' }).timezone);
  assert.ok(check({ timezone: 'Local' }).timezone);
  assert.ok(check({ missed_run_policy: 'twice' }).missed_run_policy);
  assert.ok(check({ op_id: '' }).op_id);
  assert.ok(check({ op_id: 'container.remove', params: { container: 'web' } }).op_id);
  assert.ok(check({ params: {} })['param:container']);
  assert.ok(check({ params: { container: '{{container}}' } })['param:container'], 'a schedule has no trigger to fill a placeholder');
});

test('the schedule payload and form round trip', () => {
  const form = { ...blankScheduleForm('Europe/Paris'), name: ' nightly ', op_id: 'container.restart', params: { container: ' web ', unused: '' }, skip_if_unhealthy: true };
  const payload = buildSchedulePayload(form);
  assert.deepEqual(payload, {
    name: 'nightly',
    enabled: true,
    cron_expr: '0 3 * * *',
    timezone: 'Europe/Paris',
    op_id: 'container.restart',
    params: { container: 'web' },
    skip_if_unhealthy: true,
    missed_run_policy: 'skip',
    notify_on_failure: true,
  });
  const again = scheduleFormFrom({ ...payload, id: 7, last_status: 'succeeded' });
  assert.deepEqual(buildSchedulePayload(again), payload);
});

test('window forms: scopes, effects, durations and one-off times', () => {
  const now = new Date('2030-06-01T10:00:00');
  const good = { ...blankWindowForm('UTC', now), name: 'deploy' };
  assert.deepEqual(validateWindowForm(good, now), { ok: true, errors: {} });
  const check = (over) => validateWindowForm({ ...good, ...over }, now).errors;
  assert.ok(check({ name: '' }).name);
  assert.ok(check({ banner: 'b'.repeat(LIMITS.banner + 1) }).banner);
  assert.ok(check({ scope_kind: 'container_pattern', pattern: '' }).pattern);
  assert.ok(check({ scope_kind: 'container_pattern', pattern: '(' }).pattern);
  assert.deepEqual(check({ scope_kind: 'container_pattern', pattern: '^db$' }), {});
  assert.ok(check({ scope_kind: 'label_env', pattern: 'pr od' }).pattern);
  assert.deepEqual(check({ scope_kind: 'label_env', pattern: 'prod' }), {});
  assert.ok(check({ scope_kind: 'galaxy' }).scope_kind);
  assert.ok(check({ suppress_alerts: false, hold_automation: false, hold_updates: false }).effects);
  assert.ok(check({ ends_at: good.starts_at }).ends_at, 'it must end after it starts');
  assert.ok(check({ starts_at: '', ends_at: '' }).starts_at);
  assert.ok(check({ starts_at: '2030-06-01T11:00', ends_at: '2030-08-01T11:00' }).ends_at, 'longer than 31 days');
  assert.ok(check({ starts_at: '2020-01-01T10:00', ends_at: '2020-01-01T12:00' }).ends_at, 'already over');

  const recurring = { ...good, recurring: true, cron_expr: '0 2 * * 0', duration_minutes: 120 };
  assert.deepEqual(validateWindowForm(recurring, now), { ok: true, errors: {} });
  const rec = (over) => validateWindowForm({ ...recurring, ...over }, now).errors;
  assert.ok(rec({ cron_expr: '61 * * * *' }).cron_expr);
  assert.ok(rec({ timezone: '../etc' }).timezone);
  assert.ok(rec({ duration_minutes: 0 }).duration_minutes);
  assert.ok(rec({ duration_minutes: 10081 }).duration_minutes);
});

test('local datetime inputs convert to instants and back', () => {
  const iso = localInputToISO('2030-06-01T11:30');
  assert.match(iso, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00\.000Z$/);
  assert.equal(isoToLocalInput(iso), '2030-06-01T11:30');
  assert.equal(localInputToISO(''), '');
  assert.equal(localInputToISO('not a date'), '');
  assert.equal(localInputToISO('2030-13-45T25:61'), '');
  assert.equal(isoToLocalInput(''), '');
  assert.equal(isoToLocalInput('garbage'), '');
});

test('the window payload differs for one-off and recurring windows', () => {
  const now = new Date('2030-06-01T10:00:00');
  const oneOff = buildWindowPayload({ ...blankWindowForm('UTC', now), name: ' deploy ', scope_kind: 'container_pattern', pattern: ' ^web$ ' });
  assert.equal(oneOff.name, 'deploy');
  assert.equal(oneOff.pattern, '^web$');
  assert.equal(oneOff.recurring, false);
  assert.match(oneOff.starts_at, /Z$/);
  assert.match(oneOff.ends_at, /Z$/);
  assert.equal('cron_expr' in oneOff, false);

  const recurring = buildWindowPayload({ ...blankWindowForm('Europe/Paris', now), name: 'weekly', recurring: true, duration_minutes: '90', scope_kind: 'all', pattern: 'ignored' });
  assert.equal(recurring.cron_expr, '0 2 * * 0');
  assert.equal(recurring.duration_minutes, 90);
  assert.equal(recurring.pattern, '', 'a window for everything has no pattern');
  assert.equal(recurring.timezone, 'Europe/Paris');
  assert.equal('starts_at' in recurring, false);

  const again = windowFormFrom({ ...oneOff, id: 3 });
  assert.equal(again.starts_at, isoToLocalInput(oneOff.starts_at));
  assert.equal(again.scope_kind, 'container_pattern');
});

test('window state, effects and scope in words', () => {
  const now = Date.parse('2030-06-01T10:00:00Z');
  assert.equal(windowState({ active_now: true }, now), 'active');
  assert.equal(windowState({ recurring: true }, now), 'recurring');
  assert.equal(windowState({ ends_at: '2030-06-01T09:00:00Z' }, now), 'ended');
  assert.equal(windowState({ ends_at: '2030-06-02T09:00:00Z' }, now), 'upcoming');
  assert.deepEqual(windowEffects({ suppress_alerts: true, hold_automation: true }), ['Alerts muted', 'Automation on hold']);
  assert.deepEqual(windowEffects({ hold_updates: true }), ['Updates on hold']);
  assert.equal(windowScopeText({ scope_kind: 'all' }), 'Everything');
  assert.equal(windowScopeText({ scope_kind: 'container_pattern', pattern: '^db$' }), 'Containers matching ^db$');
  assert.equal(windowScopeText({ scope_kind: 'label_env', pattern: 'prod' }), 'Environment prod');
  // A window about containers the viewer cannot see comes without its pattern.
  assert.equal(windowScopeText({ scope_kind: 'container_pattern', pattern: '' }), 'Some of your containers');
  assert.equal(windowScopeText({ scope_kind: 'label_env' }), 'Some of your containers');
});
