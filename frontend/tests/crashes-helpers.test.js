import test from 'node:test';
import assert from 'node:assert/strict';
import {
  reasonLabel,
  reasonSeverity,
  severityBadge,
  exitLabel,
  loopBadge,
  formatBytes,
  formatUptime,
  memoryUse,
  filterReports,
  groupByContainer,
  containerNames,
  mergeReports,
  buildQuery,
  scopeNote,
  timeline,
  changeNotice,
  logNotice,
  restartTarget,
  sparkline,
  sampleSeries,
  relativeTime,
  changeKindLabel,
  healthSummary,
  REASON_FILTERS,
  LOOP_THRESHOLD,
} from '../src/features/crashes/crashes.js';

const report = (over = {}) => ({
  id: 1,
  container_name: 'web',
  container_id: 'abcdef0123456789',
  node_id: 'node-a',
  reason: 'exit_nonzero',
  exit_code: 1,
  signal: '',
  oom_killed: false,
  loop_count: 1,
  created_at: '2026-06-10T12:00:00Z',
  ...over,
});

test('reasonLabel names every reason and falls back to a generic crash', () => {
  assert.equal(reasonLabel('oom'), 'Out of memory');
  assert.equal(reasonLabel('exit_nonzero'), 'Crashed');
  assert.equal(reasonLabel('unhealthy'), 'Unhealthy');
  assert.equal(reasonLabel('something-new'), 'Crashed');
  assert.equal(reasonLabel(undefined), 'Crashed');
  assert.deepEqual(REASON_FILTERS.map((f) => f.value), ['all', 'oom', 'exit_nonzero', 'unhealthy']);
});

test('severity mapping follows the attention item the backend raises', () => {
  assert.equal(reasonSeverity(report()), 'high');
  assert.equal(reasonSeverity(report({ reason: 'unhealthy' })), 'medium');
  assert.equal(reasonSeverity(report({ reason: 'oom', oom_killed: true })), 'critical');
  assert.equal(reasonSeverity(report({ oom_killed: true })), 'critical', 'an OOM kill is critical whatever the reason says');
  assert.equal(reasonSeverity(report({ loop_count: LOOP_THRESHOLD })), 'critical');
  assert.equal(reasonSeverity(report({ loop_count: LOOP_THRESHOLD - 1 })), 'high');
  assert.equal(reasonSeverity(report({ reason: 'unhealthy', loop_count: 5 })), 'critical');
  assert.equal(reasonSeverity(null), 'info');
  assert.equal(reasonSeverity(undefined), 'info');
});

test('severityBadge maps reports onto the existing badge classes', () => {
  assert.equal(severityBadge(report()), 'badge-error');
  assert.equal(severityBadge(report({ reason: 'oom' })), 'badge-error');
  assert.equal(severityBadge(report({ reason: 'unhealthy' })), 'badge-warning');
  assert.equal(severityBadge(null), 'badge-dim');
});

test('exitLabel shows the code, the signal, and the container that never exited', () => {
  assert.equal(exitLabel(report({ exit_code: 137, signal: 'SIGKILL' })), 'Exit 137 (SIGKILL)');
  assert.equal(exitLabel(report({ exit_code: 1 })), 'Exit 1');
  assert.equal(exitLabel(report({ exit_code: 0 })), 'Exit 0');
  assert.equal(exitLabel(report({ exit_code: -1 })), 'Did not exit');
  assert.equal(exitLabel({}), 'Unknown');
  assert.equal(exitLabel(null), 'Unknown');
});

test('loopBadge appears from the second crash and turns critical from the third', () => {
  assert.equal(loopBadge(report({ loop_count: 1 })), null);
  assert.equal(loopBadge(report({ loop_count: 0 })), null);
  assert.equal(loopBadge(null), null);
  assert.deepEqual(loopBadge(report({ loop_count: 2 })), { text: '2× in 10 min', level: 'medium' });
  assert.deepEqual(loopBadge(report({ loop_count: 12 })), { text: '12× in 10 min', level: 'critical' });
});

test('formatBytes uses binary units and tolerates junk', () => {
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1024), '1.0 KiB');
  assert.equal(formatBytes(256 * 1024 * 1024), '256 MiB');
  assert.equal(formatBytes(1.5 * 1024 * 1024 * 1024), '1.5 GiB');
  assert.equal(formatBytes(5 * 1024 ** 4), '5.0 TiB');
  assert.equal(formatBytes(0), '—');
  assert.equal(formatBytes(-4), '—');
  assert.equal(formatBytes(NaN), '—');
  assert.equal(formatBytes(undefined), '—');
  assert.equal(formatBytes(1024 * 1024 - 1), '1.0 MiB');
  assert.equal(formatBytes(1023), '1023 B');
});

test('formatUptime renders seconds and marks unknown values', () => {
  assert.equal(formatUptime(0), '0 ms');
  assert.equal(formatUptime(45), '45.0 s');
  assert.equal(formatUptime(723), '12m 03s');
  assert.equal(formatUptime(null), '—');
  assert.equal(formatUptime(undefined), '—');
  assert.equal(formatUptime(-3), '—');
});

test('memoryUse compares the last reading with the limit', () => {
  assert.deepEqual(memoryUse(report({ last_memory: 250 * 1024 * 1024, memory_limit: 256 * 1024 * 1024 })), { text: '250 MiB of 256 MiB', percent: 98 });
  assert.deepEqual(memoryUse(report({ last_memory: 300 * 1024 * 1024, memory_limit: 256 * 1024 * 1024 })).percent, 100, 'capped at 100');
  assert.deepEqual(memoryUse(report({ last_memory: 64 * 1024 * 1024, memory_limit: 0 })), { text: '64.0 MiB (no limit)', percent: null });
  assert.deepEqual(memoryUse(report({ last_memory: 0, memory_limit: 0 })), { text: '—', percent: null });
  assert.deepEqual(memoryUse(report({ last_memory: 0, memory_limit: 1024 * 1024 })), { text: '— of 1.0 MiB', percent: null });
  assert.deepEqual(memoryUse(null), { text: '—', percent: null });
});

test('filterReports narrows by container substring and by reason', () => {
  const list = [
    report({ id: 3, container_name: 'web-1', reason: 'oom' }),
    report({ id: 2, container_name: 'db', reason: 'exit_nonzero' }),
    report({ id: 1, container_name: 'web-2', reason: 'unhealthy', container_id: 'feed0123' }),
  ];
  assert.equal(filterReports(list).length, 3);
  assert.deepEqual(filterReports(list, { container: 'WEB' }).map((r) => r.id), [3, 1], 'case-insensitive substring');
  assert.deepEqual(filterReports(list, { reason: 'oom' }).map((r) => r.id), [3]);
  assert.deepEqual(filterReports(list, { container: 'web', reason: 'unhealthy' }).map((r) => r.id), [1]);
  assert.deepEqual(filterReports(list, { container: 'feed01' }).map((r) => r.id), [1], 'also matches the container id');
  assert.deepEqual(filterReports(list, { container: '  db  ' }).map((r) => r.id), [2], 'surrounding spaces are ignored');
  assert.deepEqual(filterReports(list, { container: 'nope' }), []);
  assert.deepEqual(filterReports(null), []);
});

test('groupByContainer collapses reports per container, newest crash first, with the worst severity', () => {
  const list = [
    report({ id: 5, container_name: 'db', created_at: '2026-06-10T12:05:00Z' }),
    report({ id: 4, container_name: 'web', created_at: '2026-06-10T12:04:00Z', reason: 'oom' }),
    report({ id: 3, container_name: 'db', created_at: '2026-06-10T12:03:00Z', reason: 'unhealthy' }),
    report({ id: 2, container_name: 'web', created_at: '2026-06-10T12:02:00Z' }),
    report({ id: 1, container_name: 'web', created_at: '2026-06-10T12:01:00Z', node_id: 'node-b' }),
  ];
  const groups = groupByContainer(list);
  assert.deepEqual(groups.map((g) => [g.name, g.node, g.count]), [['db', 'node-a', 2], ['web', 'node-a', 2], ['web', 'node-b', 1]]);
  assert.equal(groups[0].latest.id, 5);
  assert.equal(groups[0].severity, 'high');
  assert.equal(groups[1].severity, 'critical', 'one OOM makes the group critical');
  assert.deepEqual(groups[1].reports.map((r) => r.id), [4, 2]);
  assert.deepEqual(groupByContainer([]), []);
  assert.deepEqual(groupByContainer(null), []);
});

test('containerNames is sorted and distinct', () => {
  assert.deepEqual(containerNames([report({ container_name: 'web' }), report({ container_name: 'db' }), report({ container_name: 'web' })]), ['db', 'web']);
  assert.deepEqual(containerNames(undefined), []);
});

test('mergeReports appends a page without duplicates and keeps newest first', () => {
  const merged = mergeReports([{ id: 9 }, { id: 8 }, { id: 7 }], [{ id: 7 }, { id: 6 }, { id: 5 }]);
  assert.deepEqual(merged.map((r) => r.id), [9, 8, 7, 6, 5]);
  assert.deepEqual(mergeReports([], [{ id: 1 }]).map((r) => r.id), [1]);
  assert.deepEqual(mergeReports(null, null), []);
});

test('buildQuery only includes what is set and escapes it', () => {
  assert.equal(buildQuery(), '');
  assert.equal(buildQuery({}), '');
  assert.equal(buildQuery({ limit: 50 }), '?limit=50');
  assert.equal(buildQuery({ container: 'web', limit: 20, beforeId: 77 }), '?container=web&limit=20&before_id=77');
  assert.equal(buildQuery({ container: 'a b&c=d' }), '?container=a+b%26c%3Dd');
});

test('scopeNote tells hub users that remote nodes are not covered', () => {
  assert.equal(scopeNote(null), '');
  assert.equal(scopeNote({ mode: 'standalone', remote_nodes_included: false }), '');
  assert.equal(scopeNote({ mode: 'hub', remote_nodes_included: false, note: 'Only this hub.' }), 'Only this hub.');
  assert.match(scopeNote({ mode: 'hub', remote_nodes_included: false }), /hub/);
});

test('timeline tells started -> ran for -> died', () => {
  const steps = timeline(report({ exit_code: 137, signal: 'SIGKILL', started_at: '2026-06-10T11:47:57Z', finished_at: '2026-06-10T12:00:00Z', uptime_seconds: 723, created_at: '2026-06-10T12:00:01Z' }));
  assert.deepEqual(steps.map((s) => s.key), ['started', 'uptime', 'died', 'captured']);
  assert.equal(steps[1].detail, '12m 03s');
  assert.equal(steps[2].detail, 'Exit 137 (SIGKILL)');
  assert.equal(steps[2].at, '2026-06-10T12:00:00Z');

  const unknown = timeline(report({ started_at: null, finished_at: null, uptime_seconds: null }));
  assert.deepEqual(unknown.map((s) => s.key), ['started', 'died']);
  assert.equal(unknown[0].detail, 'start time unknown');
  assert.equal(unknown[1].at, '2026-06-10T12:00:00Z', 'falls back to the capture time');

  assert.equal(timeline(report({ exit_code: -1 }))[1].label, 'Memory exhausted');
  assert.deepEqual(timeline(null), []);
});

test('changeNotice distinguishes a config change from an image change', () => {
  assert.equal(changeNotice(report()), '');
  assert.match(changeNotice(report({ changed_since_last_run: true, config_hash: 'b', prev_config_hash: 'a' })), /compose configuration/);
  assert.match(changeNotice(report({ changed_since_last_run: true, config_hash: 'a', prev_config_hash: 'a' })), /image changed/);
  assert.match(changeNotice(report({ changed_since_last_run: true })), /image changed/);
  assert.equal(changeNotice(null), '');
});

test('logNotice explains missing and partial logs', () => {
  assert.equal(logNotice(report()), '');
  assert.equal(logNotice(report({ logs_note: 'The container was already removed.' })), 'The container was already removed.');
  assert.match(logNotice(report({ logs_unavailable: true })), /could not be captured/);
  assert.match(logNotice(report({ logs_omitted: true })), /crash-looping/);
  assert.match(logNotice(report({ logs_truncated: true })), /newest part/);
  assert.equal(logNotice(null), '');
});

test('restartTarget finds the live container, preferring the one that crashed', () => {
  const containers = [{ id: 'aaa', name: 'db' }, { id: 'bbb', name: 'web' }];
  assert.equal(restartTarget(report(), containers), 'bbb');
  assert.equal(restartTarget(report({ container_name: 'gone' }), containers), null);
  assert.equal(restartTarget(report(), []), null);
  assert.equal(restartTarget(report(), null), null);
  assert.equal(restartTarget(null, containers), null);

  // the container was recreated: its old id is gone, the name now belongs to the new one
  assert.equal(restartTarget(report({ container_id: 'old-id' }), [{ id: 'new-id', name: 'web' }]), 'new-id');
  // two containers carry the name: the one that crashed wins
  const twins = [{ id: 'other', name: 'web' }, { id: 'abcdef0123456789', name: 'web' }];
  assert.equal(restartTarget(report(), twins), 'abcdef0123456789');
});

test('restartTarget never offers a container of another node', () => {
  const remote = { id: 'rrr', name: 'web', is_remote: true, node_id: 'spoke-1' };
  assert.equal(restartTarget(report(), [remote]), null, 'a remote container of the same name is another workload');
  assert.equal(restartTarget(report(), [remote, { id: 'bbb', name: 'web', is_remote: false }]), 'bbb');
  assert.equal(restartTarget(report({ container_id: 'rrr' }), [remote]), null);
});

test('sparkline scales a series into the chart box', () => {
  const s = sparkline([0, 50, 100], { width: 104, height: 54, pad: 2 });
  assert.equal(s.count, 3);
  assert.equal(s.points, '2,52 52,27 102,2');
  assert.equal(s.min, 0);
  assert.equal(s.max, 100);
  assert.equal(s.last, 100);
  assert.equal(s.limitY, null);
});

test('sparkline draws the limit line and keeps a series near its limit near the top', () => {
  const s = sparkline([40, 50], { width: 104, height: 54, pad: 2, max: 100 });
  assert.equal(s.limitY, 2, 'the limit is the top of the chart');
  const y = Number(s.points.split(' ')[1].split(',')[1]);
  assert.ok(y > 20, 'half of the limit sits in the lower half');
  assert.equal(sparkline([10, 20], { max: 5 }).limitY !== null, true);
});

test('sparkline copes with empty, single-point and non-numeric input', () => {
  assert.deepEqual(sparkline([]), { points: '', count: 0, min: 0, max: 0, last: 0, limitY: null });
  assert.deepEqual(sparkline(null), { points: '', count: 0, min: 0, max: 0, last: 0, limitY: null });
  assert.equal(sparkline([NaN, undefined, 'x']).count, 0);
  const one = sparkline([7], { width: 104, height: 54, pad: 2 });
  assert.equal(one.count, 1);
  assert.equal(one.points.split(' ').length, 2, 'a single reading is drawn as a flat line');
  const flat = sparkline([0, 0, 0]);
  assert.equal(flat.count, 3, 'an all-zero series does not divide by zero');
  assert.ok(!flat.points.includes('NaN'));
});

test('sampleSeries splits CPU and memory', () => {
  const series = sampleSeries([{ t: 'a', cpu: 1, memory: 10 }, { t: 'b', cpu: 2, memory: 20 }]);
  assert.deepEqual(series, { cpu: [1, 2], memory: [10, 20], from: 'a', to: 'b' });
  assert.deepEqual(sampleSeries(undefined), { cpu: [], memory: [], from: null, to: null });
});

test('relativeTime guards empty values', () => {
  const now = Date.parse('2026-06-10T12:10:00Z');
  assert.equal(relativeTime('2026-06-10T12:05:00Z', now), '5m ago');
  assert.equal(relativeTime('', now), '');
  assert.equal(relativeTime(null, now), '');
});

test('changeKindLabel and healthSummary', () => {
  assert.equal(changeKindLabel('audit'), 'Audit');
  assert.equal(changeKindLabel('operation'), 'Operation');
  assert.equal(changeKindLabel('update'), 'Image update');
  assert.equal(changeKindLabel('gitops'), 'GitOps');
  assert.equal(changeKindLabel('other'), 'Change');
  assert.equal(healthSummary(null), '');
  assert.equal(healthSummary({ status: 'unhealthy', failing_streak: 3 }), 'unhealthy, 3 failed checks in a row');
  assert.equal(healthSummary({ status: 'starting', failing_streak: 0 }), 'starting');
  assert.equal(healthSummary({}), 'unknown');
});
