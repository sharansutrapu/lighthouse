import test from 'node:test';
import assert from 'node:assert/strict';
import {
  approvalStatusMeta,
  candidateStatusMeta,
  canApproveUpdate,
  classifySemverJump,
  indexUpdateCheckItems,
  parseSemver,
  pinRuleLabel,
  policyModeMeta,
  safeExternalURL,
  shortDigest,
  summarizeGate,
  updateBadgeMeta,
  validatePolicyForm,
} from '../src/features/updates/updates.js';

test('candidateStatusMeta labels every pipeline state and passes unknown ones through', () => {
  const expected = {
    available: ['Available', 'info'],
    pending_approval: ['Needs approval', 'warning'],
    blocked_gate: ['Blocked by gate', 'error'],
    held: ['Held by window', 'warning'],
    cooldown: ['In cooldown', 'dim'],
    pinned: ['Pinned', 'dim'],
    applied: ['Applied', 'success'],
    up_to_date: ['Up to date', 'success'],
    dismissed: ['Dismissed', 'dim'],
    error: ['Check error', 'error'],
  };
  for (const [status, [label, tone]] of Object.entries(expected)) {
    assert.deepEqual(candidateStatusMeta(status), { label, tone }, status);
  }
  assert.deepEqual(candidateStatusMeta('weird'), { label: 'weird', tone: 'dim' });
  assert.deepEqual(candidateStatusMeta(''), { label: 'Unknown', tone: 'dim' });
  assert.deepEqual(candidateStatusMeta(undefined), { label: 'Unknown', tone: 'dim' });
});

test('approvalStatusMeta labels each approval state', () => {
  assert.deepEqual(approvalStatusMeta('pending'), { label: 'Pending', tone: 'warning' });
  assert.deepEqual(approvalStatusMeta('approved'), { label: 'Approved', tone: 'success' });
  assert.deepEqual(approvalStatusMeta('applied'), { label: 'Applied', tone: 'success' });
  assert.deepEqual(approvalStatusMeta('denied'), { label: 'Denied', tone: 'error' });
  assert.deepEqual(approvalStatusMeta('failed'), { label: 'Failed', tone: 'error' });
  assert.deepEqual(approvalStatusMeta('superseded'), { label: 'Superseded', tone: 'dim' });
  assert.deepEqual(approvalStatusMeta('odd'), { label: 'odd', tone: 'dim' });
  assert.deepEqual(approvalStatusMeta(null), { label: 'Unknown', tone: 'dim' });
});

test('policyModeMeta defaults to notify and is case-insensitive', () => {
  assert.equal(policyModeMeta().label, 'Notify');
  assert.equal(policyModeMeta('').label, 'Notify');
  assert.equal(policyModeMeta('garbage').label, 'Notify');
  assert.deepEqual(['off', 'AUTO', 'Approval'].map((m) => policyModeMeta(m).label), ['Off', 'Auto', 'Approval']);
  assert.deepEqual(['off', 'auto', 'approval', 'notify'].map((m) => policyModeMeta(m).tone), ['dim', 'success', 'warning', 'info']);
});

test('pinRuleLabel describes each pin and defaults to no pin', () => {
  assert.match(pinRuleLabel('major-lock'), /^Lock major/);
  assert.match(pinRuleLabel('MINOR'), /^Lock minor/);
  assert.match(pinRuleLabel('patch'), /^Lock patch/);
  assert.equal(pinRuleLabel(), 'No pin (all updates)');
  assert.equal(pinRuleLabel('anything'), 'No pin (all updates)');
});

test('updateBadgeMeta covers every jump size, the digest default and hidden states', () => {
  const base = { update_available: true };
  assert.deepEqual(updateBadgeMeta({ ...base, semver_jump: 'MAJOR' }), { visible: true, label: 'Major update', tone: 'error', jumpLabel: 'major', releaseNotesUrl: '' });
  assert.equal(updateBadgeMeta({ ...base, semver_jump: 'minor' }).tone, 'warning');
  assert.equal(updateBadgeMeta({ ...base, semver_jump: 'patch' }).label, 'Patch update');
  const digest = updateBadgeMeta({ ...base, release_notes_url: 'https://example.com/notes' });
  assert.equal(digest.label, 'New digest');
  assert.equal(digest.jumpLabel, 'digest');
  assert.equal(digest.releaseNotesUrl, 'https://example.com/notes');
  assert.equal(updateBadgeMeta({ ...base, release_notes_url: 'javascript:alert(1)' }).releaseNotesUrl, '');
  assert.equal(updateBadgeMeta({ update_available: false }).visible, false);
  assert.equal(updateBadgeMeta(null).visible, false);
});

test('safeExternalURL only lets http(s) through and tolerates junk', () => {
  assert.equal(safeExternalURL('  http://a.test/x  '), 'http://a.test/x');
  assert.equal(safeExternalURL('ftp://a.test'), '');
  assert.equal(safeExternalURL('not a url'), '');
  assert.equal(safeExternalURL('   '), '');
  assert.equal(safeExternalURL(42), '');
});

test('semver helpers: v-prefix, optional patch, suffixes and the digest fallback', () => {
  assert.deepEqual(parseSemver(' v1.2 '), { major: 1, minor: 2, patch: 0 });
  assert.deepEqual(parseSemver('2.0.5-alpine'), { major: 2, minor: 0, patch: 5 });
  assert.equal(parseSemver('latest'), null);
  assert.equal(parseSemver(null), null);
  assert.equal(classifySemverJump('1.2.3', '2.0.0'), 'major');
  assert.equal(classifySemverJump('1.2.3', '1.3.0'), 'minor');
  assert.equal(classifySemverJump('1.2.3', '1.2.4'), 'patch');
  assert.equal(classifySemverJump('1.2.3', '1.2.3'), 'digest');
  assert.equal(classifySemverJump('2.0.0', '1.9.9'), 'digest', 'a downgrade is not an upgrade');
  assert.equal(classifySemverJump('latest', '1.0.0'), 'digest');
});

test('shortDigest strips the algorithm prefix and shortens to 12 characters', () => {
  assert.equal(shortDigest('sha256:0123456789abcdef0123'), '0123456789ab');
  assert.equal(shortDigest(' abc '), 'abc');
  const placeholder = shortDigest('');
  assert.equal(shortDigest(null), placeholder);
  assert.equal(shortDigest('   '), placeholder);
  assert.notEqual(placeholder, shortDigest('abc'));
});

test('canApproveUpdate needs an admin, a pending request and a different requester', () => {
  const admin = { id: 1, is_admin: true };
  assert.equal(canApproveUpdate({ status: 'pending', requested_by_id: 2 }, admin), true);
  assert.equal(canApproveUpdate({ status: 'pending' }, admin), true, 'an unknown requester may be approved');
  assert.equal(canApproveUpdate({ status: 'pending', requested_by_id: 1 }, admin), false, 'no self-approval');
  assert.equal(canApproveUpdate({ status: 'approved', requested_by_id: 2 }, admin), false);
  assert.equal(canApproveUpdate({ status: 'pending' }, { id: 3, is_admin: false }), false);
  assert.equal(canApproveUpdate(null, admin), false);
  assert.equal(canApproveUpdate({ status: 'pending' }, null), false);
});

const validForm = { subject: 'web', cooldown_hours: 24, health_timeout_seconds: 60 };

test('validatePolicyForm explains each invalid field', () => {
  assert.equal(validatePolicyForm(validForm), '');
  assert.equal(validatePolicyForm(null), 'Enter a subject (container, stack or label).');
  assert.equal(validatePolicyForm({ ...validForm, subject: '  ' }), 'Enter a subject (container, stack or label).');
  assert.equal(validatePolicyForm({ ...validForm, subject: 'x'.repeat(256) }), 'The subject must be at most 255 characters.');
  assert.equal(validatePolicyForm({ ...validForm, subject: 'x'.repeat(255) }), '');
  for (const cooldown of ['', null, 1.5, -1, 721, 'abc']) {
    assert.match(validatePolicyForm({ ...validForm, cooldown_hours: cooldown }), /^Cooldown must be/, `cooldown ${cooldown}`);
  }
  for (const timeout of ['', null, 4, 601, 5.5]) {
    assert.match(validatePolicyForm({ ...validForm, health_timeout_seconds: timeout }), /^Health timeout must be/, `timeout ${timeout}`);
  }
  assert.equal(validatePolicyForm({ ...validForm, cooldown_hours: '0', health_timeout_seconds: '600' }), '', 'bounds are inclusive and strings are numbers');
});

test('indexUpdateCheckItems indexes by container id, name and subject and skips junk', () => {
  const a = { container_id: 'id1', container_name: 'web', subject: 'stack/web' };
  const b = { subject: 'only-subject' };
  const map = indexUpdateCheckItems([a, null, 'x', b, {}]);
  assert.equal(map.id1, a);
  assert.equal(map.web, a);
  assert.equal(map['stack/web'], a);
  assert.equal(map['only-subject'], b);
  assert.deepEqual(indexUpdateCheckItems('nope'), {});
  assert.deepEqual(indexUpdateCheckItems(undefined), {});
});

test('summarizeGate reports not checked, blocked (with diff), no scan and passed', () => {
  assert.deepEqual(summarizeGate(null), { label: 'Not checked', tone: 'dim', reasons: [], diffText: '' });
  assert.equal(summarizeGate({}).label, 'Not checked');
  const diff = { available: true, new_count: 2, fixed_count: 1, unchanged_count: 5 };
  const blocked = summarizeGate({ allowed: false, decision: { scanned: true, reasons: [{ message: 'critical CVE' }, {}, { message: '' }] }, diff });
  assert.equal(blocked.label, 'Blocked');
  assert.equal(blocked.tone, 'error');
  assert.deepEqual(blocked.reasons, ['critical CVE']);
  assert.match(blocked.diffText, /^\+2 new .* -1 fixed .* 5 unchanged$/);
  assert.equal(summarizeGate({ allowed: false, decision: {} }).diffText, '');
  assert.deepEqual(summarizeGate({ allowed: false, decision: { reasons: 'x' } }).reasons, []);
  assert.deepEqual(summarizeGate({ allowed: true, decision: { scanned: false, warnings: ['not scanned'] } }), { label: 'No scan', tone: 'warning', reasons: ['not scanned'], diffText: '' });
  assert.deepEqual(summarizeGate({ allowed: true, decision: { scanned: false } }).reasons, []);
  assert.deepEqual(summarizeGate({ allowed: true, decision: { scanned: true, reasons: [{ message: 'x' }] }, diff: { available: false } }), { label: 'Gate passed', tone: 'success', reasons: [], diffText: '' });
});
