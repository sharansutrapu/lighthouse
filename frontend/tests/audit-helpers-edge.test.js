import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAuditQueryParams,
  computeReplayFrameIndex,
  escapeCsvCell,
  formatAuditStatusClass,
  formatReplayTime,
  parseAsciicast,
  summarizeAccessDiff,
} from '../src/features/audit/auditHelpers.js';

const cast = (...lines) => lines.map((l) => (typeof l === 'string' ? l : JSON.stringify(l))).join('\n');

test('formatAuditStatusClass is case-insensitive and treats unknown values as errors', () => {
  for (const s of ['Success', ' succeeded ', 'OK']) assert.equal(formatAuditStatusClass(s), 'is-success', s);
  for (const s of ['started', 'Pending', 'DETECTED', 'rollback']) assert.equal(formatAuditStatusClass(s), 'is-warning', s);
  for (const s of ['Failed', 'Denied', '', null, undefined, 'whatever']) assert.equal(formatAuditStatusClass(s), 'is-error', String(s));
});

test('buildAuditQueryParams maps filters, trims values and skips blanks', () => {
  const params = buildAuditQueryParams({ q: ' root ', actorType: 'pat', status: '', user: null, limit: 0, cursor: undefined, from: '2026-01-01' });
  assert.equal(params.toString(), 'paginated=true&q=root&actor_type=pat&from=2026-01-01&limit=0');
  assert.equal(buildAuditQueryParams({ paginated: false }).toString(), '', 'exports are not paginated');
  assert.equal(buildAuditQueryParams().toString(), 'paginated=true');
  assert.equal(buildAuditQueryParams({ category: 'auth', action: 'login', resource: 'x', to: 'y' }).get('category'), 'auth');
});

test('escapeCsvCell neutralises formulas (also behind leading spaces) and quotes special characters', () => {
  assert.equal(escapeCsvCell(null), '');
  assert.equal(escapeCsvCell(undefined), '');
  assert.equal(escapeCsvCell(42), '42');
  assert.equal(escapeCsvCell('plain'), 'plain');
  for (const lead of ['=', '+', '-', '@', '\t', '\r']) {
    assert.ok(escapeCsvCell(`${lead}cmd`).replace(/^"/, '').startsWith(`'${lead}`), JSON.stringify(lead));
  }
  assert.equal(escapeCsvCell('  =SUM(A1)'), "'  =SUM(A1)", 'spaces do not hide a formula');
  assert.equal(escapeCsvCell('   '), '   ');
  assert.equal(escapeCsvCell('a,b'), '"a,b"');
  assert.equal(escapeCsvCell('say "hi"'), '"say ""hi"""');
  assert.equal(escapeCsvCell('line\nbreak'), '"line\nbreak"');
  assert.equal(escapeCsvCell('=1,2'), `"'=1,2"`, 'formula guard and quoting combine');
});

test('parseAsciicast reads the header, applies defaults and caps the terminal size', () => {
  const full = parseAsciicast(cast({ version: 2, width: 120, height: 40, timestamp: 1700000000, title: 'demo', env: { SHELL: '/bin/sh' } }));
  assert.deepEqual(full, { header: { version: 2, width: 120, height: 40, timestamp: 1700000000, title: 'demo', env: { SHELL: '/bin/sh' } }, events: [], duration: 0 });
  const sparse = parseAsciicast(cast({}));
  assert.deepEqual(sparse.header, { version: 2, width: 80, height: 24, timestamp: 0, title: '', env: {} });
  const hostile = parseAsciicast(cast({ width: 99999, height: -5 }));
  assert.equal(hostile.header.width, 1000);
  assert.equal(hostile.header.height, 24);
  assert.equal(parseAsciicast(cast({ width: 'x', height: 0.5 })).header.height, 24);
});

test('parseAsciicast: empty input and a header that is not an object', () => {
  const empty = { header: { version: 2, width: 80, height: 24 }, events: [], duration: 0 };
  assert.deepEqual(parseAsciicast(''), empty);
  assert.deepEqual(parseAsciicast(null), empty);
  assert.deepEqual(parseAsciicast('\n  \n'), empty);
  const noHeader = parseAsciicast(cast([0.5, 'o', 'hi'], [1, 'o', 'yo']));
  assert.deepEqual(noHeader.header, { version: 2, width: 80, height: 24 });
  assert.equal(noHeader.events.length, 2, 'an array first line is an event, not a header');
  const broken = parseAsciicast(cast('{not json', [1, 'o', 'x']));
  assert.deepEqual(broken.header, { version: 2, width: 80, height: 24 });
  assert.deepEqual(broken.events.map((e) => e.data), ['x'], 'the unreadable first line is dropped');
  assert.equal(parseAsciicast(cast(5, [1, 'o', 'x'])).events.length, 1, 'a scalar first line is not a header either');
});

test('parseAsciicast: events are validated, sorted, and resize events carry their size', () => {
  const out = parseAsciicast(cast(
    { version: 2, width: 80, height: 24 },
    [2, 'o', 'later'],
    [1, 'r', '100x30'],
    [1.5, 'r', '0x30'],
    [1.6, 'r', '5000x30'],
    [1.7, 'r', 'abc'],
    [0, 'o', 'first'],
    [3, 'o'],
    { not: 'an array' },
    ['x', 'o', 'bad time'],
    [-1, 'o', 'negative'],
    '{"half": ',
    [4, 'i', 12],
  ));
  assert.deepEqual(out.events.map((e) => [e.time, e.code, e.data]), [
    [0, 'o', 'first'],
    [1, 'r', '100x30'],
    [1.5, 'r', '0x30'],
    [1.6, 'r', '5000x30'],
    [1.7, 'r', 'abc'],
    [2, 'o', 'later'],
    [4, 'i', '12'],
  ]);
  assert.deepEqual(out.events.map((e) => [e.cols, e.rows]), [[null, null], [100, 30], [null, null], [null, null], [null, null], [null, null], [null, null]]);
  assert.equal(out.duration, 4);
});

test('computeReplayFrameIndex counts the events at or before the target time', () => {
  const events = [0, 1, 1, 2, 5].map((time) => ({ time }));
  assert.equal(computeReplayFrameIndex(events, -1), 0);
  assert.equal(computeReplayFrameIndex(events, 0), 1);
  assert.equal(computeReplayFrameIndex(events, 1), 3);
  assert.equal(computeReplayFrameIndex(events, 1.5), 3);
  assert.equal(computeReplayFrameIndex(events, 5), 5);
  assert.equal(computeReplayFrameIndex(events, 99), 5);
  assert.equal(computeReplayFrameIndex([], 1), 0);
  assert.equal(computeReplayFrameIndex(null, 1), 0);
});

test('formatReplayTime renders mm:ss.t and clamps bad values to zero', () => {
  assert.equal(formatReplayTime(0), '00:00.0');
  assert.equal(formatReplayTime(65.43), '01:05.4');
  assert.equal(formatReplayTime(3599.99), '59:59.9');
  assert.equal(formatReplayTime(-3), '00:00.0');
  assert.equal(formatReplayTime(NaN), '00:00.0');
  assert.equal(formatReplayTime(Infinity), '00:00.0');
  assert.equal(formatReplayTime(undefined), '00:00.0');
});

test('summarizeAccessDiff counts each list and ignores non-arrays', () => {
  assert.deepEqual(summarizeAccessDiff(null), { added: 0, removed: 0, changed: 0, totalChanges: 0 });
  assert.deepEqual(summarizeAccessDiff({ added_users: [1, 2], removed_users: [3], changed_users: [4, 5, 6] }), { added: 2, removed: 1, changed: 3, totalChanges: 6 });
  assert.deepEqual(summarizeAccessDiff({ added_users: 'x', removed_users: null }), { added: 0, removed: 0, changed: 0, totalChanges: 0 });
});
