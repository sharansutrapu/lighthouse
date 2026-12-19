import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_GUARDS,
  backtestSummary,
  blankRuleForm,
  blankScheduleForm,
  blankWindowForm,
  buildRulePayload,
  buildSchedulePayload,
  buildWindowPayload,
  cleanParams,
  decisionInfo,
  hasPlaceholder,
  isoToLocalInput,
  localInputToISO,
  ruleFormFrom,
  ruleSentence,
  runStatusInfo,
  scheduleFormFrom,
  scopePhrase,
  statusChip,
  toneClass,
  triggerInfoOf,
  triggerPhrase,
  validateOperationParams,
  validateParamsTemplate,
  validateRuleForm,
  validateScheduleForm,
  validateScope,
  validateWindowForm,
  windowEffects,
  windowFormFrom,
  windowScopeText,
  windowState,
} from '../src/features/automation/forms.js';

const op = (over = {}) => ({ id: 'restart', title: 'Restart container', can_run: true, params: [], ...over });

test('triggerInfoOf prefers the server description and falls back to the built-in one', () => {
  assert.equal(triggerInfoOf('mystery'), null);
  assert.deepEqual(triggerInfoOf('oom'), { type: 'oom', target: 'container', fields: [], defaults: {}, available: true, title: 'oom' });
  const merged = triggerInfoOf('unhealthy_for', [{ type: 'unhealthy_for', target: 'node', defaults: { minutes: 9 }, available: false, title: 'Unhealthy' }]);
  assert.deepEqual(merged, { type: 'unhealthy_for', target: 'node', fields: ['minutes'], defaults: { minutes: 9 }, available: false, title: 'Unhealthy' });
  const unknownToClient = triggerInfoOf('custom', [{ type: 'custom', target: 'system', defaults: { limit: 1, other: 2 } }]);
  assert.deepEqual(unknownToClient, { type: 'custom', target: 'system', fields: ['limit', 'other'], defaults: { limit: 1, other: 2 }, available: true, title: 'custom' });
  assert.deepEqual(triggerInfoOf('custom', [{ type: 'custom', target: 'system' }]).fields, []);
});

test('validateParamsTemplate allows only the three placeholders and refuses secrets', () => {
  assert.equal(validateParamsTemplate(undefined, 'container'), '');
  assert.equal(validateParamsTemplate({ cmd: 'echo {{ container }} {{node}} {{reason}}', n: null }, 'container'), '');
  assert.match(validateParamsTemplate({ 'Bad-Name': 'x' }, 'container'), /is not a valid parameter name/);
  assert.match(validateParamsTemplate({ api_token: 'x' }, 'container'), /looks like a secret/);
  assert.match(validateParamsTemplate({ a: 'x'.repeat(513) }, 'container'), /^a is too long \(at most 512 characters\)/);
  assert.match(validateParamsTemplate({ a: 'bad\u0001' }, 'container'), /must not contain control characters/);
  assert.match(validateParamsTemplate({ a: '{{container' }, 'container'), /a \{\{placeholder\}\} is not closed/);
  assert.match(validateParamsTemplate({ a: 'x}}' }, 'container'), /is not closed/);
  assert.match(validateParamsTemplate({ a: '{{secret}}' }, 'container'), /unknown placeholder \{\{secret\}\}/);
  assert.match(validateParamsTemplate({ a: '{{container}}' }, 'node'), /only available to rules about a container/);
  assert.equal(validateParamsTemplate({ a: '{{node}}' }, 'node'), '');
});

test('validateOperationParams checks required values, types and placeholders', () => {
  const operation = op({
    params: [
      { name: 'count', label: 'Count', type: 'int', required: true },
      { name: 'force', type: 'bool' },
      { name: 'mode', label: 'Mode', type: 'enum', enum: ['a', 'b'] },
      { name: 'note', type: 'string' },
      { name: 'free', type: 'enum' },
    ],
  });
  assert.deepEqual(validateOperationParams(undefined, {}), {});
  assert.deepEqual(validateOperationParams(operation, { count: '5', force: 'true', mode: 'a', note: 'hi' }), {});
  assert.deepEqual(validateOperationParams(operation, undefined), { count: 'Count is required.' });
  assert.equal(validateOperationParams(operation, { count: '1.5' }).count, 'Count must be a whole number.');
  assert.equal(validateOperationParams(operation, { count: '1', force: 'yes' }).force, 'force must be true or false.');
  assert.equal(validateOperationParams(operation, { count: '1', mode: 'c' }).mode, 'Mode must be one of a, b.');
  assert.equal(validateOperationParams(operation, { count: '1', free: 'x' }).free, 'free must be one of .', 'an enum without values accepts nothing');
  assert.equal(validateOperationParams(operation, { count: '1', note: 'x'.repeat(513) }).note, 'note is too long.');
  assert.equal(validateOperationParams(operation, { count: '{{node}}' }).count, 'Placeholders such as {{container}} are only available in automation rules.');
  assert.equal(validateOperationParams(operation, { count: '{{node}}' }, { allowPlaceholders: true }).count, 'Count needs a fixed value, not a placeholder.');
  assert.deepEqual(validateOperationParams(operation, { count: '1', note: '{{reason}}' }, { allowPlaceholders: true }), {});
  assert.equal(hasPlaceholder('a {{x}}'), true);
  assert.equal(hasPlaceholder(undefined), false);
  assert.deepEqual(cleanParams({ a: ' x ', b: '  ', c: null, d: 0 }), { a: 'x', d: '0' });
  assert.deepEqual(cleanParams(undefined), {});
});

test('blankRuleForm and ruleFormFrom fill defaults from the trigger and the saved rule', () => {
  const blank = blankRuleForm();
  assert.equal(blank.trigger_type, 'unhealthy_for');
  assert.deepEqual(blank.trigger_params, { minutes: 3 });
  assert.deepEqual(blank.scope, { container_regex: '', env: '', node_id: '' });
  assert.deepEqual({ c: blank.cooldown_seconds, a: blank.max_attempts_per_hour, b: blank.breaker_threshold }, { c: 300, a: 3, b: 3 });
  assert.deepEqual(blankRuleForm('mystery').trigger_params, {}, 'an unknown trigger has no defaults');

  const fromEmpty = ruleFormFrom({});
  assert.deepEqual([fromEmpty.name, fromEmpty.enabled, fromEmpty.trigger_type, fromEmpty.action_kind, fromEmpty.op_id, fromEmpty.notify_human, fromEmpty.notify_message, fromEmpty.prod_opt_in], ['', true, 'unhealthy_for', 'notify', '', false, '', false]);
  assert.deepEqual([fromEmpty.cooldown_seconds, fromEmpty.max_attempts_per_hour, fromEmpty.breaker_threshold], [DEFAULT_GUARDS.cooldown_seconds, DEFAULT_GUARDS.max_attempts_per_hour, DEFAULT_GUARDS.breaker_threshold]);

  const saved = ruleFormFrom({
    name: 'r', enabled: false, trigger_type: 'restart_loop', trigger_params: { deaths: 5 }, scope: { env: 'prod' }, op_id: 'restart', params: { a: '1' },
    notify_human: 1, notify_message: 'hi', cooldown_seconds: 60, max_attempts_per_hour: 7, breaker_threshold: 2, prod_opt_in: 1,
  });
  assert.deepEqual(saved.trigger_params, { deaths: 5, window_minutes: 10 });
  assert.deepEqual(saved.scope, { container_regex: '', env: 'prod', node_id: '' });
  assert.deepEqual([saved.enabled, saved.action_kind, saved.notify_human, saved.prod_opt_in, saved.cooldown_seconds, saved.max_attempts_per_hour, saved.breaker_threshold], [false, 'operation', true, true, 60, 7, 2]);
});

test('validateScope: container, system and node scopes', () => {
  assert.deepEqual(validateScope('container', undefined), {});
  assert.deepEqual(validateScope('container', { container_regex: '^web', env: 'prod', node_id: 'spoke-1' }), {});
  assert.match(validateScope('container', { node_id: 'bad node!' }).node_id, /^Use "local"/);
  assert.equal(validateScope('container', { container_regex: '(' }).container_regex, 'This is not a valid regular expression.');
  assert.match(validateScope('container', { container_regex: 'x'.repeat(201) }).container_regex, /at most 200 characters/);
  assert.match(validateScope('container', { container_regex: 'a\u0000b' }).container_regex, /control characters/);
  assert.match(validateScope('container', { env: 'bad env' }).env, /^Use 1-40 letters/);
  assert.match(validateScope('system', { node_id: 'spoke-1' }).node_id, /Disk rules look at the host/);
  assert.deepEqual(validateScope('system', { node_id: 'local' }), {});
  assert.deepEqual(validateScope('system', {}), {});
  assert.match(validateScope('node', { node_id: 'local' }).node_id, /^Pick a connected node/);
  assert.deepEqual(validateScope('node', { node_id: 'spoke-1' }), {});
  assert.deepEqual(validateScope('node', {}), {});
});

test('validateRuleForm reports each field problem and accepts a complete rule', () => {
  const operations = [op(), op({ id: 'locked', can_run: false }), op({ id: 'needs', params: [{ name: 'n', label: 'N', type: 'int', required: true }] })];
  const good = { ...blankRuleForm(), name: 'Restart web', op_id: 'restart' };
  assert.deepEqual(validateRuleForm(good, { operations }), { ok: true, errors: {} });
  assert.deepEqual(validateRuleForm({ ...good, action_kind: 'notify', op_id: '' }, { operations }).ok, true);

  const none = validateRuleForm({ ...good, name: ' ', trigger_type: 'mystery' }, { operations });
  assert.match(none.errors.name, /^Give it a name/);
  assert.equal(none.errors.trigger_type, 'Choose what should trigger the rule.');

  assert.equal(validateRuleForm({ ...good, trigger_type: 'unhealthy_for' }, { triggers: [{ type: 'unhealthy_for', available: false }], operations }).errors.trigger_type, 'This trigger needs LightHouse to run in hub mode.');
  assert.match(validateRuleForm({ ...good, trigger_params: { minutes: 0 } }, { operations }).errors.minutes, /^Minutes must be a whole number from 1 to 1440/);
  assert.match(validateRuleForm({ ...good, trigger_params: {} }, { operations }).errors.minutes, /^Minutes must be/);
  assert.equal(validateRuleForm({ ...good, op_id: '' }, { operations }).errors.op_id, 'Choose the operation to run.');
  assert.equal(validateRuleForm({ ...good, op_id: 'ghost' }, { operations }).errors.op_id, 'This operation does not exist.');
  assert.equal(validateRuleForm({ ...good, op_id: 'ghost' }, {}).errors.op_id, undefined, 'without an operations list nothing can be checked');
  assert.equal(validateRuleForm({ ...good, op_id: 'locked' }, { operations }).errors.op_id, 'Your account may not run this operation.');
  assert.match(validateRuleForm({ ...good, params: { a: '{{bogus}}' } }, { operations }).errors.params, /unknown placeholder/);
  assert.equal(validateRuleForm({ ...good, op_id: 'needs' }, { operations }).errors['param:n'], 'N is required.');
  assert.match(validateRuleForm({ ...good, notify_message: 'x'.repeat(301) }, { operations }).errors.notify_message, /at most 300 characters/);
  assert.match(validateRuleForm({ ...good, cooldown_seconds: 5 }, { operations }).errors.cooldown_seconds, /^The cooldown must be 30 to 86400 seconds/);
  assert.match(validateRuleForm({ ...good, max_attempts_per_hour: 0 }, { operations }).errors.max_attempts_per_hour, /^Attempts per hour must be 1 to 60/);
  assert.match(validateRuleForm({ ...good, breaker_threshold: '' }, { operations }).errors.breaker_threshold, /^The breaker threshold must be 1 to 20/);
  assert.match(validateRuleForm({ ...good, name: 'x'.repeat(101) }, { operations }).errors.name, /^The name must be at most 100/);
});

test('buildRulePayload shapes the request for operation and notify-only rules', () => {
  const form = { ...blankRuleForm(), name: ' r ', op_id: 'restart', params: { a: ' 1 ', b: '' }, scope: { container_regex: ' ^w ', env: ' prod ', node_id: ' n1 ' }, notify_message: ' m ', cooldown_seconds: '60.9', max_attempts_per_hour: '4', breaker_threshold: 2, notify_human: true, prod_opt_in: true };
  assert.deepEqual(buildRulePayload(form), {
    name: 'r', enabled: true, trigger_type: 'unhealthy_for', trigger_params: { minutes: 3 }, scope: { container_regex: '^w', env: 'prod', node_id: 'n1' },
    op_id: 'restart', params: { a: '1' }, notify_human: true, notify_message: 'm', cooldown_seconds: 60, max_attempts_per_hour: 4, breaker_threshold: 2, prod_opt_in: true,
  });
  const notifyOnly = buildRulePayload({ ...form, action_kind: 'notify', enabled: false, notify_human: false }, []);
  assert.deepEqual([notifyOnly.op_id, notifyOnly.params, notifyOnly.notify_human, notifyOnly.enabled], ['', {}, true, false]);
  const nodeScoped = buildRulePayload({ ...blankRuleForm('node_offline'), name: 'n', scope: { container_regex: '^x', env: 'prod', node_id: 'n1' } });
  assert.deepEqual(nodeScoped.scope, { node_id: 'n1' }, 'container-only scope fields are dropped for other targets');
  assert.deepEqual(buildRulePayload({ ...blankRuleForm('mystery'), name: 'm' }).trigger_params, {});
  assert.equal(buildRulePayload({ trigger_type: 'oom', action_kind: 'notify' }).name, '');
});

test('triggerPhrase, scopePhrase and ruleSentence read like sentences', () => {
  assert.equal(triggerPhrase('unhealthy_for'), 'a container has been unhealthy for 3 minutes');
  assert.equal(triggerPhrase('unhealthy_for', { minutes: 1 }), 'a container has been unhealthy for 1 minute');
  assert.equal(triggerPhrase('restart_loop'), 'a container dies 3 times within 10 minutes');
  assert.equal(triggerPhrase('restart_loop', { deaths: 5, window_minutes: 1 }), 'a container dies 5 times within 1 minute');
  assert.equal(triggerPhrase('oom'), 'a container runs out of memory');
  assert.equal(triggerPhrase('exit_nonzero'), 'a container exits with an error');
  assert.equal(triggerPhrase('disk_high'), 'the host disk is 85% full');
  assert.equal(triggerPhrase('disk_high', { percent: 90 }), 'the host disk is 90% full');
  assert.equal(triggerPhrase('node_offline'), 'a node has been offline for 2 minutes');
  assert.equal(triggerPhrase('mystery'), 'mystery');
  assert.equal(triggerPhrase(''), 'something happens');
  assert.equal(scopePhrase(), '');
  assert.equal(scopePhrase({ container_regex: '^web', env: 'prod', node_id: 'local' }), 'names matching ^web, environment prod, this host only');
  assert.equal(scopePhrase({ node_id: 'n1' }), 'node n1');

  const operations = [op({ title: 'Restart it' })];
  assert.equal(ruleSentence({ trigger_type: 'oom', op_id: 'restart' }, { operations }), 'When a container runs out of memory → Restart it');
  assert.equal(ruleSentence({ trigger_type: 'oom', op_id: 'restart', op_title: 'Title' }), 'When a container runs out of memory → Title');
  assert.equal(ruleSentence({ trigger_type: 'oom', op_id: 'unknown' }), 'When a container runs out of memory → unknown');
  assert.equal(ruleSentence({ trigger_type: 'oom', op_id: 'restart', notify_human: true, scope: { env: 'prod' } }, { operations }), 'When a container runs out of memory (environment prod) → Restart it and notify a person');
  assert.equal(ruleSentence({ trigger_type: 'oom' }), 'When a container runs out of memory → notify a person');
});

test('statusChip, toneClass, decisionInfo and runStatusInfo name every state and default sensibly', () => {
  assert.deepEqual(['breaker_open', 'disabled', 'dry_run', 'live', 'odd', undefined].map((status) => statusChip({ status })), [
    { label: 'Breaker open', tone: 'error' }, { label: 'Disabled', tone: 'dim' }, { label: 'Dry-run', tone: 'warning' },
    { label: 'Live', tone: 'success' }, { label: 'odd', tone: 'dim' }, { label: 'Unknown', tone: 'dim' },
  ]);
  assert.deepEqual(['success', 'warning', 'error', 'dim', 'other', undefined].map(toneClass), ['badge-success', 'badge-warning', 'badge-error', 'badge-dim', 'badge-dim', 'badge-dim']);
  assert.deepEqual(decisionInfo('fired'), { label: 'Acted', tone: 'success' });
  assert.deepEqual(decisionInfo('skipped_cooldown'), { label: 'Cooling down', tone: 'warning' });
  assert.deepEqual(decisionInfo('some_new_decision'), { label: 'some new decision', tone: 'dim' });
  assert.deepEqual(decisionInfo(undefined), { label: '', tone: 'dim' });
  assert.deepEqual(runStatusInfo(undefined), { label: 'Never run', tone: 'dim' });
  assert.deepEqual(runStatusInfo('succeeded'), { label: 'Succeeded', tone: 'success' });
  assert.deepEqual(runStatusInfo('interrupted'), { label: 'Interrupted', tone: 'warning' });
  assert.deepEqual(runStatusInfo('mystery'), { label: 'mystery', tone: 'dim' });
});

test('backtestSummary explains unsupported, silent and acting rules', () => {
  assert.equal(backtestSummary(null), '');
  assert.equal(backtestSummary({ supported: false }), 'This trigger cannot be replayed.');
  assert.equal(backtestSummary({ supported: false, approximations: ['Disk history is not kept.'] }), 'Disk history is not kept.');
  assert.match(backtestSummary({ supported: true, days: 7, would_fire: 0, events_considered: 0 }), /^Over the last 7 days LightHouse found nothing/);
  assert.match(backtestSummary({ supported: true, days: 1, would_fire: 0, events_considered: 3 }), /^Over the last 1 day this rule would not have acted \(3 matching events held back or ignored\)\.$/);
  assert.equal(
    backtestSummary({ supported: true, days: 7, would_fire: 2, skipped: { cooldown: 3, scope: 0 }, containers: ['web', 'db'], breaker_would_open: true }),
    'Over the last 7 days this rule would have acted 2 times on web, db; 3 held back by cooldown; its circuit breaker would have opened.',
  );
  assert.equal(backtestSummary({ supported: true, days: 1, would_fire: 1 }), 'Over the last 1 day this rule would have acted 1 time.');
});

test('schedule forms: defaults, validation and payload', () => {
  assert.deepEqual(blankScheduleForm('Asia/Tokyo').timezone, 'Asia/Tokyo');
  assert.equal(blankScheduleForm().cron_expr, '0 3 * * *');
  const empty = scheduleFormFrom({});
  assert.deepEqual([empty.name, empty.enabled, empty.cron_expr, empty.timezone, empty.op_id, empty.missed_run_policy, empty.skip_if_unhealthy, empty.notify_on_failure], ['', true, '', 'UTC', '', 'skip', false, false]);
  const saved = scheduleFormFrom({ name: 's', enabled: false, cron_expr: '* * * * *', timezone: 'Europe/Paris', op_id: 'restart', params: { a: 1 }, skip_if_unhealthy: 1, missed_run_policy: 'run_once', notify_on_failure: 1 });
  assert.deepEqual([saved.enabled, saved.timezone, saved.params, saved.skip_if_unhealthy, saved.missed_run_policy, saved.notify_on_failure], [false, 'Europe/Paris', { a: 1 }, true, 'run_once', true]);

  const operations = [op(), op({ id: 'locked', can_run: false }), op({ id: 'needs', params: [{ name: 'n', type: 'int', required: true }] })];
  const good = { ...blankScheduleForm(), name: 'Nightly', op_id: 'restart' };
  assert.deepEqual(validateScheduleForm(good, { operations }), { ok: true, errors: {} });
  const bad = validateScheduleForm({ name: '', cron_expr: 'nope', timezone: 'Not/A Zone', missed_run_policy: 'x', op_id: '' }, { operations });
  assert.deepEqual(Object.keys(bad.errors).sort(), ['cron_expr', 'missed_run_policy', 'name', 'op_id', 'timezone']);
  assert.equal(validateScheduleForm({ ...good, op_id: 'ghost' }, { operations }).errors.op_id, 'This operation does not exist.');
  assert.equal(validateScheduleForm({ ...good, op_id: 'locked' }, { operations }).errors.op_id, 'Your account may not run this operation.');
  assert.equal(validateScheduleForm({ ...good, op_id: 'needs' }, { operations }).errors['param:n'], 'n is required.');
  assert.equal(validateScheduleForm({ ...good, params: { api_key: 'abc' } }, { operations }).errors.params, 'api_key looks like a secret; schedules cannot store secrets.');
  assert.equal(validateScheduleForm({ ...good, params: { api_key: '  ' } }, { operations }).ok, true, 'an empty secret-looking parameter is ignored');
  assert.equal(validateScheduleForm({ ...good, params: undefined }, { operations }).ok, true);
  assert.equal(validateScheduleForm(good).ok, true, 'operations default to none');

  assert.deepEqual(buildSchedulePayload({ ...good, name: ' n ', cron_expr: ' * * * * * ', timezone: ' UTC ', params: { a: ' 1 ', b: '' }, skip_if_unhealthy: 1, enabled: false }), {
    name: 'n', enabled: false, cron_expr: '* * * * *', timezone: 'UTC', op_id: 'restart', params: { a: '1' }, skip_if_unhealthy: true, missed_run_policy: 'skip', notify_on_failure: true,
  });
  assert.equal(buildSchedulePayload({}).name, '');
});

test('datetime-local helpers convert both ways and reject malformed input', () => {
  assert.equal(isoToLocalInput(''), '');
  assert.equal(isoToLocalInput('garbage'), '');
  assert.equal(isoToLocalInput(undefined), '');
  const local = isoToLocalInput('2026-06-03T10:30:00Z');
  assert.match(local, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
  assert.equal(localInputToISO(local), '2026-06-03T10:30:00.000Z', 'the round trip is lossless at minute precision');
  for (const bad of ['', null, '2026-06-03', '2026-06-03 10:30', '2026-13-45T99:99']) assert.equal(localInputToISO(bad), '', String(bad));
});

test('window forms: defaults, validation and payload', () => {
  const now = new Date('2026-06-03T10:00:00Z');
  const blank = blankWindowForm('Europe/Paris', now);
  assert.deepEqual([blank.timezone, blank.scope_kind, blank.recurring, blank.suppress_alerts, blank.hold_automation, blank.hold_updates], ['Europe/Paris', 'all', false, true, true, false]);
  assert.equal(localInputToISO(blank.starts_at), '2026-06-03T11:00:00.000Z');
  assert.equal(localInputToISO(blank.ends_at), '2026-06-03T13:00:00.000Z');

  const fromEmpty = windowFormFrom({});
  assert.deepEqual([fromEmpty.name, fromEmpty.scope_kind, fromEmpty.recurring, fromEmpty.cron_expr, fromEmpty.duration_minutes, fromEmpty.starts_at, fromEmpty.ends_at, fromEmpty.suppress_alerts, fromEmpty.banner, fromEmpty.timezone], ['', 'all', false, '0 2 * * 0', 120, '', '', false, '', 'UTC']);
  assert.equal(windowFormFrom({}, 'Asia/Tokyo').timezone, 'Asia/Tokyo');
  const saved = windowFormFrom({ name: 'w', scope_kind: 'label_env', pattern: 'prod', timezone: 'Europe/Paris', recurring: 1, cron_expr: '0 1 * * *', duration_minutes: 30, starts_at: '2026-06-03T10:30:00Z', ends_at: '2026-06-03T11:30:00Z', suppress_alerts: 1, hold_automation: 1, hold_updates: 1, banner: 'b' });
  assert.deepEqual([saved.scope_kind, saved.pattern, saved.timezone, saved.recurring, saved.cron_expr, saved.duration_minutes, saved.hold_updates, saved.banner], ['label_env', 'prod', 'Europe/Paris', true, '0 1 * * *', 30, true, 'b']);
  assert.equal(localInputToISO(saved.starts_at), '2026-06-03T10:30:00.000Z');

  const good = { ...blank, name: 'Patching' };
  assert.deepEqual(validateWindowForm(good, now), { ok: true, errors: {} });
  assert.match(validateWindowForm({ ...good, banner: 'x'.repeat(301) }, now).errors.banner, /at most 300 characters/);
  assert.equal(validateWindowForm({ ...good, scope_kind: 'container_pattern', pattern: ' ' }, now).errors.pattern, 'Enter a container pattern.');
  assert.equal(validateWindowForm({ ...good, scope_kind: 'container_pattern', pattern: '(' }, now).errors.pattern, 'This is not a valid regular expression.');
  assert.match(validateWindowForm({ ...good, scope_kind: 'container_pattern', pattern: 'x'.repeat(201) }, now).errors.pattern, /at most 200/);
  assert.equal(validateWindowForm({ ...good, scope_kind: 'container_pattern', pattern: '^web' }, now).ok, true);
  assert.match(validateWindowForm({ ...good, scope_kind: 'label_env', pattern: 'bad env' }, now).errors.pattern, /^Use 1-40 letters/);
  assert.equal(validateWindowForm({ ...good, scope_kind: 'label_env', pattern: 'prod' }, now).ok, true);
  assert.equal(validateWindowForm({ ...good, scope_kind: 'weird' }, now).errors.scope_kind, 'Choose what the window covers.');
  assert.match(validateWindowForm({ ...good, suppress_alerts: false, hold_automation: false, hold_updates: false }, now).errors.effects, /^Choose at least one thing/);

  const recurring = { ...good, recurring: true };
  assert.equal(validateWindowForm(recurring, now).ok, true);
  const badRecurring = validateWindowForm({ ...recurring, cron_expr: 'x', timezone: 'No Zone', duration_minutes: 0 }, now).errors;
  assert.deepEqual(Object.keys(badRecurring).sort(), ['cron_expr', 'duration_minutes', 'timezone']);
  assert.match(badRecurring.duration_minutes, /^The duration must be 1 to 10080 minutes/);

  assert.equal(validateWindowForm({ ...good, starts_at: '', ends_at: '' }, now).errors.starts_at, 'Choose when the window starts.');
  assert.equal(validateWindowForm({ ...good, starts_at: '', ends_at: '' }, now).errors.ends_at, 'Choose when the window ends.');
  assert.equal(validateWindowForm({ ...good, ends_at: good.starts_at }, now).errors.ends_at, 'The window must end after it starts.');
  const longEnd = isoToLocalInput(new Date(now.getTime() + 40 * 86400000).toISOString());
  assert.match(validateWindowForm({ ...good, ends_at: longEnd }, now).errors.ends_at, /at most 31 days/);
  const past = { ...good, starts_at: isoToLocalInput('2026-06-01T10:00:00Z'), ends_at: isoToLocalInput('2026-06-01T12:00:00Z') };
  assert.equal(validateWindowForm(past, now).errors.ends_at, 'The window has already ended.');
  assert.equal(validateWindowForm({ ...blankWindowForm('UTC'), name: 'Now' }).ok, true, 'now defaults to the current time');
});

test('buildWindowPayload keeps only the fields that apply to the window kind', () => {
  const base = { name: ' w ', scope_kind: 'container_pattern', pattern: ' ^web ', timezone: ' ', suppress_alerts: 1, hold_automation: 0, hold_updates: 1, banner: ' b ' };
  const oneOff = buildWindowPayload({ ...base, recurring: false, starts_at: '2026-06-03T10:30', ends_at: '2026-06-03T11:30' });
  assert.deepEqual(Object.keys(oneOff).sort(), ['banner', 'ends_at', 'hold_automation', 'hold_updates', 'name', 'pattern', 'recurring', 'scope_kind', 'starts_at', 'suppress_alerts', 'timezone']);
  assert.deepEqual([oneOff.name, oneOff.pattern, oneOff.timezone, oneOff.banner, oneOff.suppress_alerts, oneOff.hold_automation], ['w', '^web', 'UTC', 'b', true, false]);
  const recurring = buildWindowPayload({ ...base, scope_kind: 'all', recurring: true, cron_expr: ' 0 2 * * 0 ', duration_minutes: '90.5', timezone: 'Europe/Paris' });
  assert.deepEqual([recurring.pattern, recurring.cron_expr, recurring.duration_minutes, recurring.timezone, 'starts_at' in recurring], ['', '0 2 * * 0', 90, 'Europe/Paris', false]);
  assert.equal(buildWindowPayload({}).name, '');
});

test('window state, effects and scope text', () => {
  const now = Date.parse('2026-06-03T12:00:00Z');
  assert.equal(windowState({ active_now: true, recurring: true }, now), 'active');
  assert.equal(windowState({ recurring: true }, now), 'recurring');
  assert.equal(windowState({ ends_at: '2026-06-03T11:00:00Z' }, now), 'ended');
  assert.equal(windowState({ ends_at: '2026-06-03T13:00:00Z' }, now), 'upcoming');
  assert.equal(windowState({ ends_at: 'garbage' }, now), 'upcoming');
  assert.equal(windowState({}, now), 'upcoming');
  assert.deepEqual(windowEffects({ suppress_alerts: true, hold_automation: true, hold_updates: true }), ['Alerts muted', 'Automation on hold', 'Updates on hold']);
  assert.deepEqual(windowEffects({}), []);
  assert.equal(windowScopeText({ scope_kind: 'container_pattern', pattern: '^web' }), 'Containers matching ^web');
  assert.equal(windowScopeText({ scope_kind: 'container_pattern' }), 'Some of your containers');
  assert.equal(windowScopeText({ scope_kind: 'label_env', pattern: 'prod' }), 'Environment prod');
  assert.equal(windowScopeText({ scope_kind: 'label_env' }), 'Some of your containers');
  assert.equal(windowScopeText({ scope_kind: 'all' }), 'Everything');
  assert.equal(windowScopeText({}), 'Everything');
});
