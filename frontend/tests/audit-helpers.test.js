import test from 'node:test';
import assert from 'node:assert/strict';
import {
  formatAuditStatusClass,
  buildAuditQueryParams,
  escapeCsvCell,
  parseAsciicast,
  computeReplayFrameIndex,
  formatReplayTime,
  summarizeAccessDiff,
} from '../src/features/audit/auditHelpers.js';

test('formatAuditStatusClass handles case-insensitive Success and error states (B-09)', () => {
  assert.equal(formatAuditStatusClass('Success'), 'is-success');
  assert.equal(formatAuditStatusClass('success'), 'is-success');
  assert.equal(formatAuditStatusClass('  OK '), 'is-success');
  assert.equal(formatAuditStatusClass('Started'), 'is-warning');
  assert.equal(formatAuditStatusClass('Rollback'), 'is-warning');
  assert.equal(formatAuditStatusClass('Failed'), 'is-error');
  assert.equal(formatAuditStatusClass('Denied'), 'is-error');
  assert.equal(formatAuditStatusClass('Forbidden'), 'is-error');
});

test('escapeCsvCell neutralizes formula injection and escapes RFC-4180 punctuation', () => {
  assert.equal(escapeCsvCell('=cmd|calc'), "'=cmd|calc");
  assert.equal(escapeCsvCell('+1+1'), "'+1+1");
  assert.equal(escapeCsvCell('-rf'), "'-rf");
  assert.equal(escapeCsvCell('@SUM(1,1)'), `"'@SUM(1,1)"`);
  assert.equal(escapeCsvCell('  =1+1'), "'  =1+1");
  assert.equal(escapeCsvCell('hello, "world"'), '"hello, ""world"""');
  assert.equal(escapeCsvCell('normal_text'), 'normal_text');
});

test('buildAuditQueryParams omits blank fields and preserves active filters', () => {
  const qs = buildAuditQueryParams({
    q: ' nginx ',
    category: 'container',
    status: 'Success',
    actorType: 'pat',
    resource: '',
    limit: 50,
    cursor: 120,
  }).toString();
  const parsed = new URLSearchParams(qs);
  assert.equal(parsed.get('paginated'), 'true');
  assert.equal(parsed.get('q'), 'nginx');
  assert.equal(parsed.get('category'), 'container');
  assert.equal(parsed.get('status'), 'Success');
  assert.equal(parsed.get('actor_type'), 'pat');
  assert.equal(parsed.get('resource'), null);
  assert.equal(parsed.get('limit'), '50');
  assert.equal(parsed.get('cursor'), '120');
});

test('parseAsciicast parses v2 header, output, resize events, and skips corrupt lines', () => {
  const raw = [
    JSON.stringify({ version: 2, width: 100, height: 30, title: 'web-1' }),
    JSON.stringify([0.1, 'o', 'hello ']),
    'not-valid-json',
    JSON.stringify([1.25, 'r', '120x40']),
    JSON.stringify([2.5, 'o', 'world']),
  ].join('\n');

  const parsed = parseAsciicast(raw);
  assert.equal(parsed.header.version, 2);
  assert.equal(parsed.header.width, 100);
  assert.equal(parsed.header.height, 30);
  assert.equal(parsed.duration, 2.5);
  assert.equal(parsed.events.length, 3);
  assert.deepEqual(parsed.events[1], { time: 1.25, code: 'r', data: '120x40', cols: 120, rows: 40 });

  assert.equal(computeReplayFrameIndex(parsed.events, 0), 0);
  assert.equal(computeReplayFrameIndex(parsed.events, 0.1), 1);
  assert.equal(computeReplayFrameIndex(parsed.events, 1.5), 2);
  assert.equal(computeReplayFrameIndex(parsed.events, 3.0), 3);
  assert.equal(formatReplayTime(65.4), '01:05.4');
});

test('parseAsciicast caps terminal sizes from a hostile recording', () => {
  const parsed = parseAsciicast(
    [
      JSON.stringify({ version: 2, width: 9999999, height: 2.7 }),
      JSON.stringify([0.5, 'r', '99999x99999']),
      JSON.stringify([1, 'r', '0x5']),
      JSON.stringify([1.5, 'r', '90x30']),
    ].join('\n'),
  );
  assert.equal(parsed.header.width, 1000);
  assert.equal(parsed.header.height, 2);
  assert.deepEqual(parsed.events.map((e) => [e.cols, e.rows]), [[null, null], [null, null], [90, 30]]);
});

test('summarizeAccessDiff counts added, removed, and changed users', () => {
  assert.deepEqual(summarizeAccessDiff(null), { added: 0, removed: 0, changed: 0, totalChanges: 0 });
  assert.deepEqual(
    summarizeAccessDiff({
      added_users: ['alice'],
      removed_users: ['bob', 'carol'],
      changed_users: [{ user_id: 3 }],
    }),
    { added: 1, removed: 2, changed: 1, totalChanges: 4 },
  );
});
