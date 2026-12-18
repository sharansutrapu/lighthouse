import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canApproveGitOpsProject,
  formatBackoffNotice,
  formatDriftBadge,
  parseComposePathsInput,
  scrubCredentialText,
} from '../src/utils/gitops2Helpers.js';

test('formatDriftBadge and formatBackoffNotice summarize project health', () => {
  assert.deepEqual(formatDriftBadge({ in_sync: true, drifted_count: 0 }), { label: 'In Sync', cls: 'badge-success' });
  assert.deepEqual(formatDriftBadge({ in_sync: false, drifted_count: 2 }), { label: '2 drifted', cls: 'badge-warn' });
  assert.equal(formatBackoffNotice({ consecutive_failures: 0 }), '');
  assert.match(formatBackoffNotice({ consecutive_failures: 3 }), /3 consecutive failures.*4m/);
});

test('scrubCredentialText masks embedded URL credentials', () => {
  const scrubbed = scrubCredentialText('fatal: could not clone https://oauth2:ghp_secret@github.com/org/repo.git');
  assert.ok(!scrubbed.includes('ghp_secret'));
  assert.ok(scrubbed.includes('https://***:***@github.com/org/repo.git'));
});

test('parseComposePathsInput and canApproveGitOpsProject enforce separation of duties', () => {
  assert.deepEqual(parseComposePathsInput('docker-compose.yml, compose.prod.yml\n'), ['docker-compose.yml', 'compose.prod.yml']);
  const proj = { status: 'awaiting_approval', last_editor_user_id: 5 };
  assert.equal(canApproveGitOpsProject(proj, { id: 5, is_admin: true }), false);
  assert.equal(canApproveGitOpsProject(proj, { id: 6, is_admin: false, can_edit_deployments: true }), true);
  assert.equal(canApproveGitOpsProject(proj, { id: 6, is_admin: false, can_edit_deployments: false }), false);
});
