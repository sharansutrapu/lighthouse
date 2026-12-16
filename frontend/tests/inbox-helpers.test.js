import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SEVERITIES,
  MAX_SNOOZE_MINUTES,
  SNOOZE_OPTIONS,
  PAGE_SIZE,
  actionKind,
  badgeCount,
  badgeLabel,
  compareItems,
  evidenceEntries,
  groupBySeverity,
  inboxBadge,
  inboxSeverityClass,
  isInternalPath,
  listPath,
  normalizeSeverity,
  openTotal,
  operationBody,
  operationRunPath,
  seenSummary,
  severityCounts,
  severityRank,
  snoozeLabel,
  snoozeMinutes,
  snoozeRequestBody,
  snoozeUntil,
  sortItems,
  subjectLabel,
  summarizeRun,
  tabById,
  timeUntil,
  usableActions,
} from '../src/features/inbox/inboxHelpers.js';

const NOW = Date.parse('2026-11-28T12:00:00Z');
const item = (id, severity, status, lastSeen, extra = {}) => ({ id, severity, status, last_seen: lastSeen, title: `item ${id}`, ...extra });

// ─── grouping and sorting ───────────────────────────────────────────────────

test('severities rank from critical down to info and unknown values rank last', () => {
  assert.deepEqual(SEVERITIES.map(severityRank), [5, 4, 3, 2, 1]);
  assert.equal(severityRank('catastrophic'), 0);
  assert.equal(severityRank(undefined), 0);
  assert.equal(normalizeSeverity('high'), 'high');
  assert.equal(normalizeSeverity('catastrophic'), 'info');
  assert.equal(normalizeSeverity(null), 'info');
});

test('items sort by severity, then open before acknowledged, then most recently seen, then newest id', () => {
  const items = [
    item(1, 'low', 'open', '2026-11-28T11:00:00Z'),
    item(2, 'critical', 'acked', '2026-11-28T11:50:00Z'),
    item(3, 'critical', 'open', '2026-11-28T10:00:00Z'),
    item(4, 'high', 'open', '2026-11-28T11:30:00Z'),
    item(5, 'high', 'open', '2026-11-28T11:45:00Z'),
    item(6, 'high', 'open', '2026-11-28T11:45:00Z'),
    item(7, 'info', 'open', '2026-11-28T11:59:00Z'),
    item(8, 'medium', 'open', 'not a date'),
  ];
  assert.deepEqual(sortItems(items).map((i) => i.id), [3, 2, 6, 5, 4, 8, 1, 7]);
  assert.deepEqual(items.map((i) => i.id), [1, 2, 3, 4, 5, 6, 7, 8], 'sorting returns a copy');
});

test('compareItems is a consistent total order, so lists never reshuffle between refreshes', () => {
  const a = item(1, 'high', 'open', '2026-11-28T11:00:00Z');
  const b = item(2, 'high', 'open', '2026-11-28T11:00:00Z');
  assert.ok(compareItems(a, b) > 0, 'the newer id sorts first when everything else ties');
  assert.ok(compareItems(b, a) < 0);
  assert.equal(compareItems(a, a), 0);
});

test('items are grouped by severity, most urgent first, leaving out empty groups', () => {
  const groups = groupBySeverity([
    item(1, 'low', 'open', '2026-11-28T11:00:00Z'),
    item(2, 'critical', 'open', '2026-11-28T11:00:00Z'),
    item(3, 'low', 'open', '2026-11-28T11:30:00Z'),
    item(4, 'weird', 'open', '2026-11-28T09:00:00Z'),
  ]);
  assert.deepEqual(groups.map((g) => [g.severity, g.label, g.items.map((i) => i.id)]), [
    ['critical', 'Critical', [2]],
    ['low', 'Low', [3, 1]],
    ['info', 'Info', [4]],
  ]);
});

test('grouping and sorting tolerate missing input', () => {
  assert.deepEqual(groupBySeverity([]), []);
  assert.deepEqual(groupBySeverity(undefined), []);
  assert.deepEqual(sortItems(null), []);
});

test('only high and critical are red, and low is not green', () => {
  assert.deepEqual(['critical', 'high', 'medium', 'low', 'info', undefined].map(inboxSeverityClass), [
    'badge-error', 'badge-error', 'badge-warning', 'badge-dim', 'badge-dim', 'badge-dim',
  ]);
});

// ─── tabs and list requests ─────────────────────────────────────────────────

test('the open tab also lists acknowledged items', () => {
  assert.equal(tabById('open').statuses, 'open,acked');
  assert.equal(tabById('snoozed').statuses, 'snoozed');
  assert.equal(tabById('resolved').statuses, 'resolved');
  assert.equal(tabById('nonsense').id, 'open', 'an unknown tab falls back to open');
});

test('list requests carry the status filter, the page size and an optional cursor', () => {
  const url = new URL(listPath('open'), 'http://x');
  assert.equal(url.pathname, '/api/attention');
  assert.equal(url.searchParams.get('status'), 'open,acked');
  assert.equal(url.searchParams.get('limit'), String(PAGE_SIZE));
  assert.equal(url.searchParams.get('before_id'), null);
  assert.equal(new URL(listPath('resolved', 42), 'http://x').searchParams.get('before_id'), '42');
  assert.equal(new URL(listPath('snoozed'), 'http://x').searchParams.get('status'), 'snoozed');
});

// ─── snooze ─────────────────────────────────────────────────────────────────

test('the snooze choices are 1 hour, 4 hours, 24 hours and 7 days', () => {
  assert.deepEqual(SNOOZE_OPTIONS.map((o) => [o.id, o.label, o.minutes]), [
    ['1h', '1 hour', 60],
    ['4h', '4 hours', 240],
    ['24h', '24 hours', 1440],
    ['7d', '7 days', 10080],
  ]);
  assert.ok(SNOOZE_OPTIONS.every((o) => o.minutes <= MAX_SNOOZE_MINUTES), 'every choice is within the server limit of 30 days');
  assert.equal(MAX_SNOOZE_MINUTES, 43200);
});

test('a snooze choice turns into minutes, a request body and a label, and anything else is refused', () => {
  assert.equal(snoozeMinutes('4h'), 240);
  assert.equal(snoozeMinutes('forever'), null);
  assert.equal(snoozeMinutes(''), null);
  assert.deepEqual(snoozeRequestBody('7d'), { minutes: 10080 });
  assert.equal(snoozeRequestBody('999d'), null);
  assert.equal(snoozeLabel('24h'), '24 hours');
  assert.equal(snoozeLabel('x'), '');
});

test('the end of a snooze is computed from the start and refused when the duration is not acceptable', () => {
  assert.equal(snoozeUntil(60, NOW), NOW + 3_600_000);
  assert.equal(snoozeUntil(1, NOW), NOW + 60_000);
  assert.equal(snoozeUntil(MAX_SNOOZE_MINUTES, NOW), NOW + 30 * 24 * 3_600_000);
  for (const bad of [0, -5, 1.5, NaN, Infinity, MAX_SNOOZE_MINUTES + 1, '60', null, undefined]) {
    assert.equal(snoozeUntil(bad, NOW), null, `${String(bad)} must not be accepted`);
  }
});

test('the end of a snooze reads as a short phrase', () => {
  assert.equal(timeUntil('2026-11-28T12:00:30Z', NOW), 'in under a minute');
  assert.equal(timeUntil('2026-11-28T12:30:00Z', NOW), 'in 30m');
  assert.equal(timeUntil('2026-11-28T16:00:00Z', NOW), 'in 4h');
  assert.equal(timeUntil('2026-12-05T12:00:00Z', NOW), 'in 7d');
  assert.equal(timeUntil('2026-11-28T11:00:00Z', NOW), 'ended');
  assert.equal(timeUntil('garbage', NOW), '');
  assert.equal(timeUntil(null, NOW), '');
});

// ─── badge and counts ───────────────────────────────────────────────────────

const summary = (by, total) => ({ open_total: total ?? 0, by_severity: by });

test('the badge counts open critical and high items only', () => {
  assert.equal(badgeCount(summary({ critical: 2, high: 3, medium: 9, low: 9, info: 9 })), 5);
  assert.equal(badgeCount(summary({ critical: 0, high: 0, medium: 4 })), 0);
  assert.equal(badgeCount(summary({ high: 1 })), 1);
});

test('the badge tolerates missing, malformed and hostile summaries', () => {
  for (const bad of [null, undefined, {}, { by_severity: null }, { by_severity: 'x' }, summary({ critical: 'many', high: NaN }), summary({ critical: -4, high: -1 })]) {
    assert.equal(badgeCount(bad), 0, JSON.stringify(bad));
  }
  assert.equal(badgeCount(summary({ critical: 1.9, high: Infinity })), 1, 'fractions round down and infinities are ignored');
});

test('the badge shows nothing for zero and caps a flood at 99+', () => {
  assert.equal(badgeLabel(0), null);
  assert.equal(badgeLabel(-3), null);
  assert.equal(badgeLabel(undefined), null);
  assert.equal(badgeLabel(7), '7');
  assert.equal(badgeLabel(99), '99');
  assert.equal(badgeLabel(100), '99+');
  assert.equal(inboxBadge(summary({ critical: 60, high: 60 })), '99+');
  assert.equal(inboxBadge(summary({ critical: 0, high: 0 })), null);
  assert.equal(inboxBadge(null), null);
});

test('severity counts list every severity in order, with zeros for missing ones', () => {
  assert.deepEqual(severityCounts(summary({ critical: 1, medium: 2, low: 'x' })).map((c) => [c.severity, c.count]), [
    ['critical', 1], ['high', 0], ['medium', 2], ['low', 0], ['info', 0],
  ]);
  assert.equal(severityCounts(null).length, 5);
  assert.equal(openTotal({ open_total: 4 }), 4);
  assert.equal(openTotal({ open_total: 'four' }), 0);
  assert.equal(openTotal(null), 0);
});

// ─── item display ───────────────────────────────────────────────────────────

test('evidence becomes labelled rows, without repeating what the subject chip already says', () => {
  const rows = evidenceEntries(
    {
      container: 'web',
      node: 'node-a',
      image: 'nginx:1',
      memory_percent: 93.5,
      oom_killed: true,
      with_fix: false,
      note: null,
      failed_at: '2026-11-28T10:00:00Z',
      details: { a: 1 },
    },
    NOW,
  );
  assert.deepEqual(rows.map((r) => r.key), ['details', 'failed_at', 'image', 'memory_percent', 'note', 'oom_killed', 'with_fix']);
  const by = Object.fromEntries(rows.map((r) => [r.key, r]));
  assert.equal(by.memory_percent.label, 'Memory percent');
  assert.equal(by.memory_percent.value, '93.5');
  assert.equal(by.oom_killed.value, 'Yes');
  assert.equal(by.with_fix.value, 'No');
  assert.equal(by.note.value, '—');
  assert.equal(by.details.value, '{"a":1}');
  assert.equal(by.failed_at.value, '2h ago');
  assert.equal(by.failed_at.title, '2026-11-28T10:00:00Z', 'the exact time stays available');
  assert.equal(by.image.title, null);
});

test('evidence tolerates anything the server might send', () => {
  assert.deepEqual(evidenceEntries(null), []);
  assert.deepEqual(evidenceEntries(undefined), []);
  assert.deepEqual(evidenceEntries('text'), []);
  assert.deepEqual(evidenceEntries({}), []);
  assert.equal(evidenceEntries({ '': 1 })[0].label, '');
});

test('the subject and the sighting history read naturally', () => {
  assert.equal(subjectLabel({ subject_kind: 'container', subject: 'web' }), 'container web');
  assert.equal(subjectLabel({ subject_kind: 'node', subject: 'edge-1' }), 'node edge-1');
  assert.equal(subjectLabel({ subject: 'backup' }), 'backup');
  assert.equal(subjectLabel({ subject_kind: 'system' }), 'system');
  assert.equal(subjectLabel(null), '');

  const seen = seenSummary({ occurrences: 12, first_seen: '2026-11-28T09:00:00Z', last_seen: '2026-11-28T11:59:00Z' }, NOW);
  assert.equal(seen, 'Seen 12 times · first 3h ago · last 1m ago');
  assert.equal(seenSummary({ occurrences: 1 }, NOW), 'Seen 1 time');
  assert.equal(seenSummary({}, NOW), 'Seen 1 time');
});

// ─── actions ────────────────────────────────────────────────────────────────

test('only in-app paths are accepted as links', () => {
  for (const ok of ['/containers/abc', '/logs?c=abc', '/inbox', '/']) assert.equal(isInternalPath(ok), true, ok);
  for (const bad of ['https://evil.example', 'http://x', '//evil.example', 'javascript:alert(1)', 'containers/abc', '/a b', '/a\\b', '', null, undefined, 42]) {
    assert.equal(isInternalPath(bad), false, String(bad));
  }
});

test('an action is an operation or a safe link, and nothing else is offered', () => {
  assert.equal(actionKind({ label: 'Restart', op_id: 'container.restart' }), 'operation');
  assert.equal(actionKind({ label: 'Open', url: '/containers/abc' }), 'link');
  assert.equal(actionKind({ label: 'Elsewhere', url: 'https://evil.example' }), null);
  assert.equal(actionKind({ label: 'Nothing' }), null);
  assert.equal(actionKind(null), null);

  const offered = usableActions({
    actions: [
      { label: 'Restart', op_id: 'container.restart', params: { container: 'abc' }, can_run: true },
      { label: 'Logs', url: '/logs?c=abc' },
      { label: 'Phish', url: 'https://evil.example' },
      { label: '', url: '/unlabelled' },
      { url: '/no-label' },
      null,
    ],
  });
  assert.deepEqual(offered.map((a) => a.label), ['Restart', 'Logs']);
  assert.deepEqual(usableActions({}), []);
  assert.deepEqual(usableActions(null), []);
});

test('an operation is run through the operations endpoint, with a dry run first', () => {
  const action = { label: 'Restart', op_id: 'container.restart', params: { container: 'abc123' } };
  assert.equal(operationRunPath(action), '/api/operations/container.restart/run');
  assert.equal(operationRunPath({ op_id: 'a/b?c' }), '/api/operations/a%2Fb%3Fc/run', 'an odd id cannot change the path');
  assert.deepEqual(operationBody(action, { dryRun: true }), { params: { container: 'abc123' }, dry_run: true, force: false });
  assert.deepEqual(operationBody(action, { dryRun: false, force: true }), { params: { container: 'abc123' }, dry_run: false, force: true });
  const body = operationBody(action, { dryRun: true });
  body.params.container = 'changed';
  assert.equal(action.params.container, 'abc123', 'the action is not shared with the request');
  assert.deepEqual(operationBody({ op_id: 'x' }, { dryRun: true }).params, {});
});

test('the answer of the operations endpoint becomes something the dialog can show', () => {
  const plan = summarizeRun({ ok: true, data: { run: { status: 'dry_run', message: 'm' }, plan: 'Would restart container web.', findings: [{ severity: 'info', message: 'fine' }] } });
  assert.deepEqual(plan, { status: 'dry_run', message: 'Would restart container web.', plan: 'Would restart container web.', findings: [{ severity: 'info', message: 'fine' }], canForce: false });

  const blocked = summarizeRun({ ok: false, status: 409, data: { run: { status: 'blocked', message: 'In a maintenance window' }, findings: [{ severity: 'block', message: 'In a maintenance window', overridable: true }] } });
  assert.equal(blocked.status, 'blocked');
  assert.equal(blocked.canForce, true, 'an overridable block can be forced');
  assert.equal(summarizeRun({ data: { run: { status: 'blocked' }, findings: [{ severity: 'block', message: 'x' }] } }).canForce, false);

  const done = summarizeRun({ ok: true, data: { run: { status: 'succeeded' }, result: { message: 'Restart container: web' } } });
  assert.equal(done.status, 'succeeded');
  assert.equal(done.message, 'Restart container: web');
  assert.deepEqual(done.findings, []);

  const denied = summarizeRun({ ok: false, status: 403, data: { run: { status: 'denied', message: 'This action is not permitted for this account.' } } });
  assert.equal(denied.status, 'denied');
  assert.equal(denied.message, 'This action is not permitted for this account.');

  assert.deepEqual(summarizeRun({ ok: false, status: 0, data: null, error: 'The server is unreachable.' }), {
    status: 'failed', message: 'The server is unreachable.', findings: [], canForce: false, plan: '',
  });
  assert.equal(summarizeRun(undefined).status, 'failed');
  assert.equal(summarizeRun({ data: { run: { status: 'failed' }, findings: 'oops' } }).findings.length, 0, 'findings that are not a list are ignored');
});
