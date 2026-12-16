import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SECTIONS, sectionLabel, changeLabel, describeChange, formatValue, highestRisk, groupChanges, sectionCounts,
  planVerdict, interpretRun, interpretPlanError, revisionTitle, revisionSummary, MODE_TEXT,
} from '../src/features/container-editor/editorChanges.js';

const ch = (path, section, extra = {}) => ({ path, section, kind: 'changed', old: 'a', new: 'b', risk: 'low', ...extra });

test('change paths read as words', () => {
  assert.equal(changeLabel('image'), 'Image');
  assert.equal(changeLabel('env.LOG_LEVEL'), 'Variable LOG_LEVEL');
  assert.equal(changeLabel('ports.80/tcp'), 'Port 80/tcp');
  assert.equal(changeLabel('mounts./data'), 'Mount /data');
  assert.equal(changeLabel('cap_add.NET_ADMIN'), 'Add capability NET_ADMIN');
  assert.equal(changeLabel('healthcheck.start_period'), 'Healthcheck start period');
  assert.equal(changeLabel('nano_cpus'), 'CPU limit');
  assert.equal(changeLabel('something.new'), 'something.new', 'an unknown path is shown as it is');
  assert.equal(changeLabel(undefined), '');
});

test('changes are described in one line, never with a placeholder', () => {
  assert.equal(describeChange(ch('image', 'basics', { old: 'nginx:1', new: 'nginx:2' })), 'Image: nginx:1 → nginx:2');
  assert.equal(describeChange(ch('env.A', 'env', { kind: 'added', old: '', new: 'x' })), 'Variable A: added x');
  assert.equal(describeChange(ch('env.A', 'env', { kind: 'removed', old: 'x', new: '' })), 'Variable A: removed (was x)');
  assert.equal(describeChange(ch('memory', 'resources', { old: '', new: '512 MiB' })), 'Memory limit: (none) → 512 MiB');
  assert.equal(formatValue(null), '(none)');
  assert.equal(formatValue(0), '0');
});

test('changes are grouped in form order and graded by their worst risk', () => {
  const groups = groupChanges([
    ch('privileged', 'security', { risk: 'high' }),
    ch('image', 'basics', { risk: 'medium' }),
    ch('env.A', 'env'),
    ch('env.B', 'env', { risk: 'medium' }),
    ch('mystery', 'future-section'),
  ]);
  assert.deepEqual(groups.map((g) => g.id), ['basics', 'env', 'security', 'future-section']);
  assert.deepEqual(groups.map((g) => g.label), ['Basics', 'Environment', 'Security', 'future-section']);
  assert.deepEqual(groups.map((g) => g.risk), ['medium', 'medium', 'high', 'low']);
  assert.deepEqual(groups[1].changes.map((c) => c.path), ['env.A', 'env.B']);
  assert.deepEqual(groupChanges([]), []);
  assert.deepEqual(groupChanges(undefined), []);
  assert.equal(highestRisk([ch('a', 'env'), ch('b', 'env', { risk: 'high' })]), 'high');
  assert.equal(highestRisk([]), '');
  assert.deepEqual(sectionCounts([ch('a', 'env'), ch('b', 'env'), ch('c', 'ports')]), { env: 2, ports: 1 });
  assert.equal(SECTIONS.length, 10);
  assert.equal(sectionLabel('logging'), 'Logging');
});

test('the plan verdict says whether Apply is allowed and how it will run', () => {
  const block = (extra = {}) => ({ severity: 'block', code: 'x', message: 'no', ...extra });
  assert.equal(planVerdict(null).mode, 'none');
  assert.equal(planVerdict({ changes: [], findings: [] }).mode, 'none');
  assert.equal(planVerdict({ changes: [ch('memory', 'resources')], in_place_ok: true, findings: [] }).mode, 'in_place');
  assert.equal(planVerdict({ changes: [ch('image', 'basics')], findings: [] }).mode, 'recreate');
  assert.equal(planVerdict({ changes: [], recreate_required: true, findings: [] }).mode, 'recreate');

  const blocked = planVerdict({ changes: [ch('image', 'basics')], findings: [block()] });
  assert.ok(blocked.blocked && !blocked.overridable);

  const compose = { changes: [ch('image', 'basics')], findings: [block({ overridable: true })] };
  assert.ok(planVerdict(compose).blocked, 'overridable, but nobody asked to override');
  assert.ok(planVerdict(compose, { canForce: false, forced: true }).blocked, 'only an administrator may override');
  assert.ok(!planVerdict(compose, { canForce: true, forced: true }).blocked);

  const mixed = { changes: [ch('image', 'basics')], findings: [block({ overridable: true }), block()] };
  assert.ok(planVerdict(mixed, { canForce: true, forced: true }).blocked, 'a block that cannot be overridden still blocks');

  const v = planVerdict({ changes: [ch('privileged', 'security', { risk: 'high' })], findings: [{ severity: 'warn' }, { severity: 'info' }] });
  assert.equal(v.warnings, 1);
  assert.equal(v.highRisk, 1);
  assert.ok(MODE_TEXT.recreate && MODE_TEXT.in_place && MODE_TEXT.none);
});

// ─── run results ─────────────────────────────────────────────────────────────

const run = (status, extra = {}) => ({ run: { status }, findings: [], result: { message: '', data: {} }, status, ...extra });

test('a successful recreate shows the new container', () => {
  const r = interpretRun({
    ok: true, status: 200, error: '',
    data: run('applied', { result: { message: 'Recreated web: image', data: { status: 'applied', mode: 'recreate', id: 'abc123', previous_name: 'web-lh-old-1', revision_id: 7, warnings: ['kept'] } } }),
  });
  assert.equal(r.state, 'applied');
  assert.ok(r.ok);
  assert.equal(r.title, 'Change applied');
  assert.equal(r.message, 'Recreated web: image');
  assert.equal(r.newId, 'abc123');
  assert.equal(r.previousName, 'web-lh-old-1');
  assert.equal(r.revisionId, 7);
  assert.deepEqual(r.warnings, ['kept']);
});

test('an in-place update and a no-op are told apart', () => {
  const inPlace = interpretRun({ ok: true, status: 200, data: run('applied', { result: { message: 'Updated web in place', data: { mode: 'in_place' } } }) });
  assert.equal(inPlace.title, 'Updated in place');
  assert.equal(inPlace.newId, '');
  const noop = interpretRun({ ok: true, status: 200, data: run('noop', { result: { message: 'web: no changes to apply', data: {} } }) });
  assert.equal(noop.state, 'noop');
  assert.ok(noop.ok);
});

test('a rollback shows why, and the probe output', () => {
  const r = interpretRun({
    ok: false, status: 422, error: 'rolled back: the new container reported unhealthy',
    data: run('rolled_back', { error: 'rolled back: the new container reported unhealthy', result: { message: '', data: { status: 'rolled_back', reason: 'the new container reported unhealthy', health_output: 'curl: (7) connection refused' } } }),
  });
  assert.equal(r.state, 'rolled_back');
  assert.ok(!r.ok);
  assert.match(r.title, /old container is running again/);
  assert.equal(r.reason, 'the new container reported unhealthy');
  assert.equal(r.healthOutput, 'curl: (7) connection refused');
  assert.equal(r.message, 'rolled back: the new container reported unhealthy');
});

test('a failed rollback is flagged as needing attention', () => {
  const r = interpretRun({ ok: false, status: 500, error: 'x; the rollback also failed (y)', data: run('rollback_failed', { result: { message: '', data: { status: 'rollback_failed', reason: 'x' } } }) });
  assert.equal(r.state, 'rollback_failed');
  assert.match(r.title, /needs attention/);
});

test('blocked, denied and failed requests keep their findings and message', () => {
  const blocked = interpretRun({
    ok: false, status: 409, error: 'compose managed',
    data: run('blocked', { findings: [{ severity: 'block', code: 'compose_managed', message: 'compose managed', overridable: true }] }),
  });
  assert.equal(blocked.state, 'blocked');
  assert.ok(blocked.canForce);
  assert.equal(blocked.findings.length, 1);

  const denied = interpretRun({ ok: false, status: 403, error: 'Only an administrator may…', data: run('denied') });
  assert.equal(denied.state, 'denied');
  assert.equal(denied.message, 'Only an administrator may…');
  assert.ok(!denied.canForce);

  const failed = interpretRun({ ok: false, status: 422, error: 'could not create the new container', data: run('failed', { result: { message: '', data: { status: 'failed' } } }) });
  assert.equal(failed.state, 'failed');
});

test('a dead connection and garbage replies still produce a readable failure', () => {
  const offline = interpretRun({ ok: false, status: 0, data: null, error: 'The server is unreachable.' });
  assert.equal(offline.state, 'failed');
  assert.equal(offline.message, 'The server is unreachable.');
  const empty = interpretRun(undefined);
  assert.equal(empty.state, 'failed');
  assert.ok(empty.message.length > 0);
  const odd = interpretRun({ ok: true, status: 200, data: { status: 'applied', result: { data: { warnings: 'not-a-list', id: 5, mode: null } } } });
  assert.deepEqual(odd.warnings, []);
  assert.equal(odd.newId, '');
});

test('a history failure is surfaced as a warning, not hidden', () => {
  const r = interpretRun({ ok: true, status: 200, data: run('applied', { result: { message: 'ok', data: { history_error: 'disk full' } } }) });
  assert.equal(r.warnings.length, 1);
  assert.match(r.warnings[0], /disk full/);
});

test('plan failures are classified for the Changes panel', () => {
  assert.equal(interpretPlanError({ status: 400, error: 'ports[0].container_port: must be between 1 and 65535', data: { error: 'x', field: 'ports[0].container_port' } }).kind, 'validation');
  assert.equal(interpretPlanError({ status: 400, error: 'x', data: { field: 'image' } }).field, 'image');
  const dangerous = interpretPlanError({ status: 403, error: 'Only an administrator…', data: { dangerous: [{ path: 'privileged', reason: 'privileged mode…' }] } });
  assert.equal(dangerous.kind, 'dangerous');
  assert.equal(dangerous.dangerous.length, 1);
  assert.equal(interpretPlanError({ status: 403, error: 'no', data: {} }).kind, 'forbidden');
  assert.equal(interpretPlanError({ status: 404, error: 'Container not found' }).kind, 'not_found');
  assert.equal(interpretPlanError({ status: 501, error: 'remote editing is not supported yet' }).kind, 'remote');
  assert.equal(interpretPlanError({ status: 0, error: 'The server is unreachable.' }).kind, 'error');
  assert.ok(interpretPlanError(undefined).message.length > 0);
});

test('history entries get titles and short summaries', () => {
  assert.equal(revisionTitle({ kind: 'initial' }), 'Original configuration');
  assert.equal(revisionTitle({ kind: 'revert' }), 'Revert');
  assert.equal(revisionTitle({ kind: 'apply' }), 'Edit');
  assert.equal(revisionTitle({ kind: 'weird' }), 'Edit');
  assert.equal(revisionSummary({ kind: 'initial', changes: [] }), 'The state before the first edit');
  assert.equal(revisionSummary({ kind: 'apply', changes: [] }), 'No recorded changes');
  assert.equal(revisionSummary({ changes: [{ path: 'image' }, { path: 'env.A' }] }), 'image, env.A');
  assert.equal(revisionSummary({ changes: ['a', 'b', 'c', 'd', 'e', 'f'].map((path) => ({ path })) }), 'a, b, c, d and 2 more');
});
