import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseSemver,
  classifySemverJump,
  shortDigest,
  safeExternalURL,
  updateBadgeMeta,
  policyModeMeta,
  pinRuleLabel,
  candidateStatusMeta,
  approvalStatusMeta,
  canApproveUpdate,
  indexUpdateCheckItems,
  summarizeGate,
  validatePolicyForm,
} from '../src/features/updates/updates.js';

test('validatePolicyForm explains cleared or out-of-range fields before sending', () => {
  const ok = { subject: 'web', cooldown_hours: 24, health_timeout_seconds: 60 };
  assert.equal(validatePolicyForm(ok), '');
  assert.notEqual(validatePolicyForm({ ...ok, subject: '  ' }), '');
  assert.notEqual(validatePolicyForm({ ...ok, cooldown_hours: '' }), '');
  assert.notEqual(validatePolicyForm({ ...ok, cooldown_hours: 721 }), '');
  assert.notEqual(validatePolicyForm({ ...ok, health_timeout_seconds: 4 }), '');
  assert.notEqual(validatePolicyForm({ ...ok, health_timeout_seconds: 1.5 }), '');
  assert.equal(validatePolicyForm({ ...ok, cooldown_hours: 0 }), '');
});

test('parseSemver parses standard and prefixed tags and rejects non-versions', () => {
  assert.deepEqual(parseSemver('1.25.3'), { major: 1, minor: 25, patch: 3 });
  assert.deepEqual(parseSemver('v2.4.0-alpine'), { major: 2, minor: 4, patch: 0 });
  assert.deepEqual(parseSemver('1.26'), { major: 1, minor: 26, patch: 0 });
  assert.equal(parseSemver('latest'), null);
  assert.equal(parseSemver('stable'), null);
  assert.equal(parseSemver(null), null);
});

test('classifySemverJump classifies major, minor, patch, and digest jumps', () => {
  assert.equal(classifySemverJump('1.25.3', '2.0.0'), 'major');
  assert.equal(classifySemverJump('1.25.3', '1.26.0'), 'minor');
  assert.equal(classifySemverJump('1.25.3', '1.25.4'), 'patch');
  assert.equal(classifySemverJump('1.25.3', '1.25.3'), 'digest');
  assert.equal(classifySemverJump('latest', 'latest'), 'digest');
});

test('shortDigest strips sha256 prefix and truncates to 12 chars', () => {
  assert.equal(shortDigest('sha256:abcdef0123456789'), 'abcdef012345');
  assert.equal(shortDigest('123456'), '123456');
  assert.equal(shortDigest(''), '—');
  assert.equal(shortDigest(null), '—');
});

test('safeExternalURL allows only http and https URLs', () => {
  assert.equal(safeExternalURL('https://github.com/nginx/nginx/releases'), 'https://github.com/nginx/nginx/releases');
  assert.equal(safeExternalURL('http://example.com/notes'), 'http://example.com/notes');
  assert.equal(safeExternalURL('javascript:alert(1)'), '');
  assert.equal(safeExternalURL('not a url'), '');
});

test('updateBadgeMeta maps update_available items with semver jump and release notes', () => {
  assert.deepEqual(updateBadgeMeta({ update_available: false, semver_jump: 'major' }), {
    visible: false, label: '', tone: 'dim', jumpLabel: '', releaseNotesUrl: '',
  });
  assert.deepEqual(updateBadgeMeta(null).visible, false);

  assert.deepEqual(updateBadgeMeta({
    update_available: true,
    semver_jump: 'major',
    release_notes_url: 'https://github.com/org/repo/releases',
  }), {
    visible: true,
    label: 'Major update',
    tone: 'error',
    jumpLabel: 'major',
    releaseNotesUrl: 'https://github.com/org/repo/releases',
  });

  assert.equal(updateBadgeMeta({ update_available: true, semver_jump: 'minor' }).tone, 'warning');
  assert.equal(updateBadgeMeta({ update_available: true, semver_jump: 'patch' }).tone, 'success');
  assert.equal(updateBadgeMeta({ update_available: true, semver_jump: 'digest', release_notes_url: 'javascript:bad' }).releaseNotesUrl, '');
});

test('policyModeMeta, pinRuleLabel, candidateStatusMeta, and approvalStatusMeta map every enum', () => {
  assert.equal(policyModeMeta('auto').tone, 'success');
  assert.equal(policyModeMeta('approval').tone, 'warning');
  assert.equal(policyModeMeta('off').tone, 'dim');
  assert.equal(policyModeMeta('notify').tone, 'info');

  assert.match(pinRuleLabel('major-lock'), /Lock major/);
  assert.match(pinRuleLabel('minor'), /Lock minor/);
  assert.match(pinRuleLabel('patch'), /Lock patch/);
  assert.match(pinRuleLabel('none'), /No pin/);

  assert.equal(candidateStatusMeta('blocked_gate').tone, 'error');
  assert.equal(candidateStatusMeta('pending_approval').tone, 'warning');
  assert.equal(candidateStatusMeta('up_to_date').tone, 'success');

  assert.equal(approvalStatusMeta('pending').tone, 'warning');
  assert.equal(approvalStatusMeta('applied').tone, 'success');
  assert.equal(approvalStatusMeta('denied').tone, 'error');
});

test('canApproveUpdate enforces admin role and rejects self-approval', () => {
  const adminA = { id: 1, is_admin: true };
  const adminB = { id: 2, is_admin: true };
  const nonAdmin = { id: 3, is_admin: false };

  const requestedByA = { id: 10, status: 'pending', requested_by_id: 1 };
  const requestedByScheduler = { id: 11, status: 'pending', requested_by_id: 0 };

  assert.equal(canApproveUpdate(requestedByA, adminA), false);
  assert.equal(canApproveUpdate(requestedByA, adminB), true);
  assert.equal(canApproveUpdate(requestedByA, nonAdmin), false);
  assert.equal(canApproveUpdate(requestedByScheduler, adminA), true);
  assert.equal(canApproveUpdate({ ...requestedByA, status: 'denied' }, adminB), false);
});

test('indexUpdateCheckItems indexes by container_id, container_name, and subject', () => {
  const map = indexUpdateCheckItems([
    { container_id: 'abc123456789', container_name: 'web', update_available: true },
    { subject: 'worker', update_available: false },
  ]);
  assert.equal(map['abc123456789'].update_available, true);
  assert.equal(map['web'].update_available, true);
  assert.equal(map['worker'].update_available, false);
});

test('summarizeGate summarizes gate decision and CVE diff', () => {
  assert.equal(summarizeGate(null).label, 'Not checked');

  const blocked = summarizeGate({
    allowed: false,
    decision: { scanned: true, reasons: [{ message: '1 critical vulnerability with a fix available.' }] },
    diff: { available: true, new_count: 2, fixed_count: 1, unchanged_count: 5 },
  });
  assert.equal(blocked.label, 'Blocked');
  assert.equal(blocked.tone, 'error');
  assert.deepEqual(blocked.reasons, ['1 critical vulnerability with a fix available.']);
  assert.equal(blocked.diffText, '+2 new · -1 fixed · 5 unchanged');

  const passed = summarizeGate({
    allowed: true,
    decision: { scanned: true, reasons: [] },
  });
  assert.equal(passed.label, 'Gate passed');
  assert.equal(passed.tone, 'success');
});
