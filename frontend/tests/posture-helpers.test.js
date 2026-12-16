import test from 'node:test';
import assert from 'node:assert/strict';
import {
  severityRank,
  severityBadge,
  scoreGrade,
  scoreColor,
  gradeLabel,
  ringGeometry,
  deltaLabel,
  deltaTone,
  sparkline,
  sortFindings,
  countsBySeverity,
  totalOf,
  tabCounts,
  visibleTabs,
  defaultTab,
  filterFindings,
  groupFindings,
  safeFixLink,
  isInternalLink,
  fixKind,
  opRequest,
  interpretOpResponse,
  validateAccept,
  acceptUntil,
  canScan,
  canAccept,
  canAckDetection,
  changeSummary,
  scanFeedback,
  containerLinkMap,
} from '../src/features/posture/postureHelpers.js';

const finding = (over) => ({ id: 1, rule_id: 'PH-008', title: 'No memory limit', severity: 'medium', subject_kind: 'container', subject: 'web', detail: 'The container has no memory limit.', last_seen: '2026-06-15T12:00:00Z', ...over });

test('score colour follows the grade bands the server uses', () => {
  assert.equal(scoreGrade(100), 'good');
  assert.equal(scoreGrade(85), 'good');
  assert.equal(scoreGrade(84), 'fair');
  assert.equal(scoreGrade(60), 'fair');
  assert.equal(scoreGrade(59), 'poor');
  assert.equal(scoreGrade(35), 'poor');
  assert.equal(scoreGrade(34), 'critical');
  assert.equal(scoreGrade(0), 'critical');
  assert.equal(scoreGrade(null), 'unknown');
  assert.equal(scoreGrade(undefined), 'unknown');
  assert.equal(scoreGrade(NaN), 'unknown');

  assert.equal(scoreColor(92), 'var(--success)');
  assert.equal(scoreColor(70), '#84cc16');
  assert.equal(scoreColor(40), 'var(--warning)');
  assert.equal(scoreColor(5), 'var(--error)');
  assert.equal(scoreColor(null), 'var(--text-mute)');
});

test('an explicit grade from the server wins over the local bands', () => {
  assert.equal(scoreColor(99, 'critical'), 'var(--error)');
  assert.equal(gradeLabel(99, 'poor'), 'Needs work');
  assert.equal(scoreColor(50, 'nonsense'), 'var(--warning)', 'an unknown grade falls back to the score');
  assert.equal(gradeLabel(null), 'Not evaluated');
  assert.equal(gradeLabel(90), 'Good');
});

test('ring geometry fills the share of the circle that the score names', () => {
  const full = ringGeometry(100, 50);
  assert.ok(Math.abs(full.circumference - 2 * Math.PI * 50) < 1e-9);
  assert.equal(full.dashOffset, 0);
  const half = ringGeometry(50, 50);
  assert.ok(Math.abs(half.dashOffset - half.circumference / 2) < 1e-9);
  assert.equal(ringGeometry(0, 50).dashOffset, ringGeometry(0, 50).circumference);
  assert.equal(ringGeometry(250).percent, 100, 'values above 100 are clamped');
  assert.equal(ringGeometry(-4).percent, 0, 'negative values are clamped');
  assert.equal(ringGeometry(NaN).percent, 0);
});

test('delta labels and tones', () => {
  assert.equal(deltaLabel(3), '+3');
  assert.equal(deltaLabel(-2), '-2');
  assert.equal(deltaLabel(0), 'no change');
  assert.equal(deltaLabel(undefined), '');
  assert.equal(deltaTone(3), 'good');
  assert.equal(deltaTone(-1), 'bad');
  assert.equal(deltaTone(0), 'neutral');
  assert.equal(deltaTone(null), 'neutral');
});

test('sparkline needs two points, keeps the points in the box and widens a flat range', () => {
  assert.equal(sparkline([]), null);
  assert.equal(sparkline([{ time: 'a', score: 80 }]), null);
  assert.equal(sparkline(undefined), null);

  const flat = sparkline([{ score: 80 }, { score: 80 }, { score: 80 }], 100, 30, 2);
  assert.equal(flat.count, 3);
  assert.equal(flat.first.y, flat.last.y, 'a stable score is a flat line');
  assert.ok(flat.max - flat.min >= 10);

  const rising = sparkline([{ score: 50 }, { score: 70 }, { score: 90 }], 100, 30, 2);
  assert.equal(rising.first.x, 2);
  assert.equal(rising.last.x, 98);
  assert.ok(rising.first.y > rising.last.y, 'a higher score is drawn higher (smaller y)');
  for (const c of [rising.first, rising.last]) {
    assert.ok(c.y >= 2 && c.y <= 28);
  }
  assert.match(rising.line, /^M2,\d/);
  assert.match(rising.area, /Z$/);

  const top = sparkline([{ score: 99 }, { score: 100 }]);
  assert.ok(top.max <= 100 && top.min >= 0, 'the range stays within 0-100');
  assert.equal(sparkline([{ score: 1 }, { score: Number.NaN }, { score: 2 }]).count, 2, 'non-numeric points are skipped');
});

test('findings sort by severity, then recency, then id, without mutating the input', () => {
  const input = [
    finding({ id: 3, severity: 'low', last_seen: '2026-06-15T13:00:00Z' }),
    finding({ id: 2, severity: 'critical', last_seen: '2026-06-14T13:00:00Z' }),
    finding({ id: 1, severity: 'critical', last_seen: '2026-06-15T09:00:00Z' }),
    finding({ id: 4, severity: 'critical', last_seen: '2026-06-15T09:00:00Z' }),
  ];
  const copy = JSON.parse(JSON.stringify(input));
  assert.deepEqual(sortFindings(input).map((f) => f.id), [1, 4, 2, 3]);
  assert.deepEqual(input, copy);
  assert.deepEqual(sortFindings(null), []);
  assert.equal(severityRank('critical') > severityRank('high'), true);
  assert.equal(severityRank('bogus'), -1);
});

test('severity counts always carry all five keys', () => {
  const counts = countsBySeverity([finding({ severity: 'high' }), finding({ severity: 'high' }), finding({ severity: 'low' }), finding({ severity: 'weird' })]);
  assert.deepEqual(counts, { critical: 0, high: 2, medium: 0, low: 1, info: 0 });
  assert.equal(totalOf(counts), 3);
  assert.equal(totalOf(undefined), 0);
  assert.deepEqual(countsBySeverity(null), { critical: 0, high: 0, medium: 0, low: 0, info: 0 });
});

test('tabs: host only for viewers who may see host findings, default is the first non-empty one', () => {
  assert.deepEqual(visibleTabs(true), ['container', 'image', 'host']);
  assert.deepEqual(visibleTabs(false), ['container', 'image']);

  const list = [finding({ subject_kind: 'image' }), finding({ subject_kind: 'image', id: 2 }), finding({ subject_kind: 'host', id: 3 })];
  const counts = tabCounts(list);
  assert.deepEqual(counts, { container: 0, image: 2, host: 1 });
  assert.equal(defaultTab(counts, visibleTabs(true)), 'image');
  assert.equal(defaultTab({ container: 0, image: 0, host: 0 }, visibleTabs(true)), 'container');
  assert.equal(defaultTab({ container: 0, image: 0, host: 4 }, visibleTabs(false)), 'container', 'a hidden tab is never the default');
});

test('filtering by tab, severity and free text', () => {
  const list = [
    finding({ id: 1, subject: 'web', severity: 'high', rule_id: 'PH-004', title: 'Container runs as root', detail: 'No user is configured.' }),
    finding({ id: 2, subject: 'db', severity: 'medium', project: 'shop', detail: 'Logs use json-file.' }),
    finding({ id: 3, subject: 'nginx:latest', subject_kind: 'image', image: 'nginx:latest', severity: 'low' }),
  ];
  assert.deepEqual(filterFindings(list, { category: 'container' }).map((f) => f.id), [1, 2]);
  assert.deepEqual(filterFindings(list, { severity: 'high' }).map((f) => f.id), [1]);
  assert.deepEqual(filterFindings(list, { search: '  ROOT ' }).map((f) => f.id), [1]);
  assert.deepEqual(filterFindings(list, { search: 'shop' }).map((f) => f.id), [2]);
  assert.deepEqual(filterFindings(list, { search: 'nginx' }).map((f) => f.id), [3]);
  assert.deepEqual(filterFindings(list, { category: 'container', search: 'nginx' }), []);
  assert.deepEqual(filterFindings(list).length, 3);
  assert.deepEqual(filterFindings(null), []);
});

test('grouping puts the worst group first and sorts inside groups', () => {
  const list = [
    finding({ id: 1, subject: 'db', severity: 'medium' }),
    finding({ id: 2, subject: 'web', severity: 'low' }),
    finding({ id: 3, subject: 'web', severity: 'critical', rule_id: 'PH-001', title: 'Privileged container' }),
    finding({ id: 4, subject: 'cache', severity: 'medium' }),
    finding({ id: 5, subject: 'db', severity: 'medium', rule_id: 'PH-017' }),
  ];
  const bySubject = groupFindings(list, 'subject');
  assert.deepEqual(bySubject.map((g) => g.key), ['web', 'db', 'cache']);
  assert.equal(bySubject[0].worst, 'critical');
  assert.deepEqual(bySubject[0].items.map((f) => f.id), [3, 2]);
  assert.equal(bySubject[1].items.length, 2, 'more findings ranks first among equally severe groups');
  assert.deepEqual(bySubject[0].counts, { critical: 1, high: 0, medium: 0, low: 1, info: 0 });

  const byRule = groupFindings(list, 'rule');
  assert.equal(byRule[0].key, 'PH-001 Privileged container');
  const bySeverity = groupFindings(list, 'severity');
  assert.deepEqual(bySeverity.map((g) => g.key), ['critical', 'medium', 'low']);
  const byProject = groupFindings([finding({ project: 'shop' }), finding({ id: 2 })], 'project');
  assert.deepEqual(byProject.map((g) => g.key).sort(), ['(no project)', 'shop']);
  assert.deepEqual(groupFindings([], 'subject'), []);
  assert.deepEqual(groupFindings(list, 'nonsense').map((g) => g.key), ['web', 'db', 'cache'], 'an unknown grouping falls back to subject');
});

test('fix links are in-app paths or https only', () => {
  assert.equal(safeFixLink('/containers/abc123/edit'), '/containers/abc123/edit');
  assert.equal(safeFixLink('https://example.com/docs'), 'https://example.com/docs');
  for (const bad of ['javascript:alert(1)', 'data:text/html,x', '//evil.example/x', '/\\evil.example', 'http://example.com', '', null, undefined, 42]) {
    assert.equal(safeFixLink(bad), '', `rejects ${String(bad)}`);
  }
  assert.equal(isInternalLink('/scans'), true);
  assert.equal(isInternalLink('//x'), false);
  assert.equal(isInternalLink('https://example.com'), false);
});

test('a fix is an operation, a link, or nothing', () => {
  assert.equal(fixKind({ label: 'x', op_id: 'container.set_limits', params: { container: 'abc' } }), 'op');
  assert.equal(fixKind({ label: 'x', url: '/containers/abc/edit' }), 'link');
  assert.equal(fixKind({ label: 'x', url: 'javascript:alert(1)' }), null);
  assert.equal(fixKind({ label: 'x' }), null);
  assert.equal(fixKind(null), null);
  assert.equal(fixKind({ op_id: 'container.set_limits', url: '/x' }), 'op', 'an operation wins over a link');
});

test('operation requests copy the params and default to a dry run', () => {
  const fix = { op_id: 'container.set_limits', params: { container: 'abc', memory_mb: '512' } };
  const req = opRequest(fix);
  assert.deepEqual(req, { params: { container: 'abc', memory_mb: '512' }, dry_run: true, force: false });
  req.params.memory_mb = '1';
  assert.equal(fix.params.memory_mb, '512', 'the finding is not modified');
  assert.deepEqual(opRequest(fix, { dryRun: false, force: true }), { params: fix.params, dry_run: false, force: true });
  assert.deepEqual(opRequest(null), { params: {}, dry_run: true, force: false });
});

test('operation responses: success, dry run, overridable block, denial and transport failure', () => {
  const dry = interpretOpResponse({ ok: true, status: 200, data: { run: { status: 'dry_run', message: '' }, plan: 'Would update web in place.', findings: [] } });
  assert.deepEqual(dry, { status: 'dry_run', message: 'Would update web in place.', findings: [], canForce: false, ok: true });

  const done = interpretOpResponse({ ok: true, status: 200, data: { run: { status: 'succeeded' }, result: { message: 'Updated resource limits of web' }, findings: null } });
  assert.equal(done.ok, true);
  assert.equal(done.message, 'Updated resource limits of web');
  assert.deepEqual(done.findings, []);

  const blocked = interpretOpResponse({
    ok: false,
    status: 409,
    data: { run: { status: 'blocked', message: 'blocked' }, findings: [{ severity: 'block', code: 'below_usage', message: 'too low', overridable: true }] },
  });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.canForce, true);

  const hard = interpretOpResponse({ ok: false, status: 409, data: { run: { status: 'blocked' }, findings: [{ severity: 'block', code: 'remote_node', message: 'remote' }] } });
  assert.equal(hard.canForce, false);

  const denied = interpretOpResponse({ ok: false, status: 403, data: { run: { status: 'denied', message: 'not permitted' }, findings: [] } });
  assert.equal(denied.status, 'denied');
  assert.equal(denied.ok, false);

  assert.deepEqual(interpretOpResponse({ ok: false, status: 400, data: { error: 'Unknown operation' }, error: 'Unknown operation' }), {
    status: 'failed',
    message: 'Unknown operation',
    findings: [],
    canForce: false,
    ok: false,
  });
  assert.equal(interpretOpResponse(undefined).status, 'failed');
});

test('accepting a risk needs a reason and 1-90 days, like the server', () => {
  assert.equal(validateAccept({ reason: 'Vendor will patch in July', days: 30 }), '');
  assert.equal(validateAccept({ reason: 'x', days: 90 }), '');
  assert.equal(validateAccept({ reason: 'x', days: 1 }), '');
  assert.match(validateAccept({ reason: '', days: 30 }), /reason/i);
  assert.match(validateAccept({ reason: '   ', days: 30 }), /reason/i);
  assert.match(validateAccept({ reason: 'x'.repeat(501), days: 30 }), /500/);
  assert.equal(validateAccept({ reason: 'x'.repeat(500), days: 30 }), '');
  for (const days of [0, 91, -1, 1.5, '', 'abc', null, undefined]) {
    assert.match(validateAccept({ reason: 'ok', days }), /1 and 90/, `days ${String(days)}`);
  }
  assert.equal(validateAccept({ reason: 'ok', days: '45' }), '', 'a number typed into an input arrives as a string');
  const until = acceptUntil(7, Date.UTC(2026, 5, 15));
  assert.equal(until.toISOString(), '2026-06-22T00:00:00.000Z');
});

test('permission helpers mirror the server rules', () => {
  const admin = { is_admin: true };
  const health = { can_view_system_health: true };
  const shell = { can_shell: true };
  const plain = { can_view_system_health: false };
  assert.equal(canScan(admin), true);
  assert.equal(canScan(health), true);
  assert.equal(canScan(plain), false);
  assert.equal(canScan(null), false);
  assert.equal(canAccept(admin), true);
  assert.equal(canAccept(health), false, 'accepting risk is for administrators only');
  assert.equal(canAccept(null), false);
  assert.equal(canAckDetection(admin), true);
  assert.equal(canAckDetection(shell), true);
  assert.equal(canAckDetection(health), false);
  assert.equal(canAckDetection(undefined), false);
});

test('change summaries and scan feedback read naturally', () => {
  assert.match(changeSummary({ baseline: true }), /first evaluation/);
  assert.equal(changeSummary({ baseline: false, new_total: 0, resolved_total: 0 }), 'Nothing changed since the previous evaluation.');
  assert.equal(changeSummary({ new_total: 2, resolved_total: 1 }), '2 new and 1 resolved since the previous evaluation.');
  assert.equal(changeSummary({ new_total: 3, resolved_total: 0 }), '3 new since the previous evaluation.');
  assert.equal(changeSummary(null), '');

  assert.equal(scanFeedback({ ok: true, data: { containers: 4, images: 3, score: 81 } }).message, 'Evaluated 4 containers and 3 images; score 81.');
  assert.equal(scanFeedback({ ok: false, status: 429, data: { retry_after_seconds: 12 } }).message, 'Try again in 12 seconds.');
  assert.equal(scanFeedback({ ok: false, status: 429, data: null }).type, 'warning');
  assert.equal(scanFeedback({ ok: false, status: 409 }).title, 'Scan in progress');
  assert.equal(scanFeedback({ ok: false, status: 503 }).title, 'Docker unavailable');
  assert.equal(scanFeedback({ ok: false, status: 403 }).title, 'Not allowed');
  assert.equal(scanFeedback({ ok: false, status: 502, error: 'The scan could not be completed' }).message, 'The scan could not be completed');
});

test('container links address the page by ID, skip remote containers and tolerate junk', () => {
  const map = containerLinkMap([
    { id: 'abc123', name: 'web' },
    { id: 'def456', name: 'db', is_remote: false },
    { id: 'zzz999', name: 'web', is_remote: true, node_id: 'edge-1' },
    { id: '', name: 'ghost' },
    { id: 'x', name: '' },
    null,
    { id: 42, name: 'numeric' },
  ]);
  assert.deepEqual([...map.entries()], [['web', 'abc123'], ['db', 'def456']]);
  assert.equal(containerLinkMap(undefined).size, 0);
  assert.equal(containerLinkMap({ not: 'a list' }).size, 0);
});

test('severity badge classes match the app palette', () => {
  assert.equal(severityBadge('critical'), 'badge-error');
  assert.equal(severityBadge('high'), 'badge-error');
  assert.equal(severityBadge('medium'), 'badge-warning');
  assert.equal(severityBadge('low'), 'badge-dim');
  assert.equal(severityBadge('info'), 'badge-dim');
  assert.equal(severityBadge(undefined), 'badge-dim');
});
