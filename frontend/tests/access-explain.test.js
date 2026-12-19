import test from 'node:test';
import assert from 'node:assert/strict';
import {
  reasonGlyph,
  reasonLabel,
  reasonClass,
  decidingReason,
  allowedCounts,
  explainHeadline,
  normalizeExplanation,
  defaultOpenCapabilities,
  patternSourceLabel,
  splitPatterns,
  validatePatternText,
  buildSimulateBody,
  lintClass,
  lintLabel,
  diffAccess,
  simulationSummary,
  MAX_PATTERN_TEXT,
  MAX_PATTERNS,
} from '../src/features/access/helpers.js';

const capabilities = [
  { capability: 'view', allowed: true, reasons: [{ status: 'pass' }, { status: 'info' }] },
  { capability: 'stop', allowed: false, reasons: [{ status: 'pass' }, { status: 'fail', message: 'ALLOW_STOP is off' }, { status: 'fail', message: 'second' }] },
  { capability: 'shell', allowed: false, reasons: [] },
];

test('normalizeExplanation turns the null lists the server sends into empty ones', () => {
  const data = { user: { username: 'ann' }, container: { name: 'web' }, warnings: null, patterns: null, capabilities: null };
  const normalized = normalizeExplanation(data);
  assert.deepEqual(normalized.warnings, []);
  assert.deepEqual(normalized.patterns, []);
  assert.deepEqual(normalized.capabilities, []);
  assert.equal(normalized.user.username, 'ann');
  assert.equal(explainHeadline(normalized), 'ann can do 0 of 0 things with web');
  const kept = normalizeExplanation({ warnings: ['x'], patterns: [{}], capabilities });
  assert.equal(kept.warnings.length, 1);
  assert.equal(kept.capabilities, capabilities);
});

test('reason statuses map to glyphs, labels and classes with a safe fallback', () => {
  assert.equal(reasonGlyph('pass'), '✓');
  assert.equal(reasonGlyph('fail'), '✕');
  assert.equal(reasonGlyph('skip'), '–');
  assert.equal(reasonGlyph('mystery'), 'i');
  assert.equal(reasonLabel('fail'), 'Requirement not met');
  assert.equal(reasonLabel(undefined), 'Note');
  assert.equal(reasonClass('pass'), 'reason-pass');
  assert.equal(reasonClass('mystery'), 'reason-info');
});

test('decidingReason is the first failing requirement', () => {
  assert.equal(decidingReason(capabilities[1]).message, 'ALLOW_STOP is off');
  assert.equal(decidingReason(capabilities[0]), null);
  assert.equal(decidingReason(capabilities[2]), null);
  assert.equal(decidingReason(undefined), null);
});

test('allowedCounts and the headline summarise an explanation', () => {
  assert.deepEqual(allowedCounts(capabilities), { allowed: 1, denied: 2, total: 3 });
  assert.deepEqual(allowedCounts(undefined), { allowed: 0, denied: 0, total: 0 });
  const explanation = { user: { username: 'alice' }, container: { name: 'web', is_remote: false }, capabilities };
  assert.equal(explainHeadline(explanation), 'alice can do 1 of 3 things with web');
  const remote = { ...explanation, container: { name: 'web', is_remote: true, node_id: 'edge-1' } };
  assert.equal(explainHeadline(remote), 'alice can do 1 of 3 things with web on edge-1');
  assert.equal(explainHeadline(null), '');
});

test('denied capabilities start open', () => {
  assert.deepEqual(defaultOpenCapabilities(capabilities), { stop: true, shell: true });
  assert.deepEqual(defaultOpenCapabilities(undefined), {});
});

test('patternSourceLabel names the list a pattern came from', () => {
  assert.equal(patternSourceLabel('team', 'sre'), 'team sre');
  assert.equal(patternSourceLabel('team'), 'team');
  assert.equal(patternSourceLabel('user'), 'account');
  assert.equal(patternSourceLabel('default'), 'default');
});

test('splitPatterns reads a list the way the server does', () => {
  assert.deepEqual(splitPatterns('web, db ,, ^api$ ,'), ['web', 'db', '^api$']);
  assert.deepEqual(splitPatterns(''), []);
  assert.deepEqual(splitPatterns(null), []);
  assert.deepEqual(splitPatterns('(a,b)'), ['(a', 'b)'], 'a comma always separates, even inside brackets');
});

test('validatePatternText enforces the size and count limits', () => {
  assert.equal(validatePatternText('web,db'), '');
  assert.ok(validatePatternText('a'.repeat(MAX_PATTERN_TEXT + 1)));
  assert.equal(validatePatternText('a'.repeat(MAX_PATTERN_TEXT)), '');
  const many = Array.from({ length: MAX_PATTERNS + 1 }, (_, i) => `p${i}`).join(',');
  assert.ok(validatePatternText(many));
  assert.equal(validatePatternText(Array.from({ length: MAX_PATTERNS }, (_, i) => `p${i}`).join(',')), '');
});

test('buildSimulateBody only adds a team when one is chosen', () => {
  assert.deepEqual(buildSimulateBody({ text: 'web*', restricted: true, teamId: '' }), { allowed_containers: 'web*', is_restricted_access: true });
  assert.deepEqual(buildSimulateBody({ text: 'web*', restricted: false, teamId: '4' }), { allowed_containers: 'web*', is_restricted_access: false, team_id: 4 });
  assert.deepEqual(buildSimulateBody({ text: undefined, restricted: undefined, teamId: 'x' }), { allowed_containers: '', is_restricted_access: false });
});

test('lint findings are classed by severity', () => {
  assert.equal(lintClass('warn'), 'badge-warning');
  assert.equal(lintClass('info'), 'badge-dim');
  assert.equal(lintLabel('warn'), 'Warning');
  assert.equal(lintLabel('info'), 'Note');
});

test('diffAccess lists who gains and loses containers, per node', () => {
  const before = { matched: [{ name: 'web', node_id: 'a' }, { name: 'db', node_id: 'a' }], matched_count: 2 };
  const after = { matched: [{ name: 'web', node_id: 'a' }, { name: 'web', node_id: 'b' }, { name: 'cache', node_id: 'a' }], matched_count: 3 };
  const diff = diffAccess(before, after);
  assert.deepEqual(diff.gained.map((c) => `${c.node_id}/${c.name}`), ['b/web', 'a/cache']);
  assert.deepEqual(diff.lost.map((c) => `${c.node_id}/${c.name}`), ['a/db']);
  assert.equal(diff.unchanged, 1);
  assert.equal(diff.approximate, false);
});

test('diffAccess says when the lists were cut short', () => {
  const capped = { matched: [{ name: 'a', node_id: '' }], matched_count: 900 };
  assert.equal(diffAccess(capped, { matched: [], matched_count: 0 }).approximate, true);
  assert.equal(diffAccess({ matched: [], matched_count: 0 }, capped).approximate, true);
  assert.deepEqual(diffAccess(undefined, undefined), { gained: [], lost: [], unchanged: 0, approximate: false });
});

test('simulationSummary words the outcome', () => {
  assert.equal(simulationSummary(null), '');
  assert.equal(simulationSummary({ unrestricted: true }), 'This account would see every container (it is not restricted).');
  assert.equal(simulationSummary({ matched_count: 2, unmatched_count: 3, hidden_count: 0 }), '2 of 5 containers would be visible');
  assert.equal(
    simulationSummary({ matched_count: 2, unmatched_count: 3, hidden_count: 1 }),
    '2 of 6 containers would be visible; 1 matching container is hidden by EXCLUDE_CONTAINERS',
  );
  assert.equal(
    simulationSummary({ matched_count: 2, unmatched_count: 3, hidden_count: 2 }),
    '2 of 7 containers would be visible; 2 matching containers are hidden by EXCLUDE_CONTAINERS',
  );
});
