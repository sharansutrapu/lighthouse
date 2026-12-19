import test from 'node:test';
import assert from 'node:assert/strict';
import {
  POLICY_PROFILES,
  buildCreateSimPayload,
  buildQuotaBody,
  buildStackSimPayload,
  canApproveRequest,
  canGrantBreakGlass,
  canManagePolicy,
  canRevokeBreakGlass,
  canSimulatePolicy,
  formatQuotaUsage,
  policyDecisionSummary,
  policyEffectClass,
  profileMetadata,
  quotaPercent,
  validateBreakGlassRequest,
  validateRuleDraft,
} from '../src/features/policy/helpers.js';

test('profileMetadata finds a profile and falls back to balanced', () => {
  assert.equal(profileMetadata('safe').id, 'safe');
  assert.equal(profileMetadata('open').adminExemptDefault, true);
  assert.equal(profileMetadata('nope'), POLICY_PROFILES[1]);
  assert.equal(profileMetadata(undefined).id, 'balanced');
});

test('permission helpers: manage, simulate, approve, grant and revoke', () => {
  const admin = { id: 1, is_admin: true };
  const user = { id: 2 };
  assert.equal(canManagePolicy(admin), true);
  assert.equal(canManagePolicy(user), false);
  assert.equal(canManagePolicy(null), false);

  assert.equal(canSimulatePolicy(null), false);
  assert.equal(canSimulatePolicy(user), false);
  for (const flag of ['is_admin', 'can_start', 'can_create_deployments', 'can_edit_deployments']) assert.equal(canSimulatePolicy({ [flag]: true }), true, flag);

  const req = { status: 'pending', requester_user_id: 9, owner_team_id: 'ops' };
  assert.equal(canApproveRequest(null, req), false);
  assert.equal(canApproveRequest(admin, null), false);
  assert.equal(canApproveRequest(admin, { ...req, status: 'approved' }), false);
  assert.equal(canApproveRequest({ id: 9, is_admin: true }, req), false, 'no self-approval');
  assert.equal(canApproveRequest(admin, req), true);
  assert.equal(canApproveRequest({ id: 3, team_id: 'ops' }, req), false, 'team approvers are off by default');
  assert.equal(canApproveRequest({ id: 3, team_id: 'ops' }, req, true), true);
  assert.equal(canApproveRequest({ id: 3, team_id: 'dev' }, req, true), false);
  assert.equal(canApproveRequest({ id: 3 }, req, true), false, 'a user without a team');
  assert.equal(canApproveRequest({ id: 3, team_id: 'ops' }, { ...req, owner_team_id: '' }, true), false, 'a request without an owner team');

  const grant = { status: 'pending', user_id: 5 };
  assert.equal(canGrantBreakGlass(admin, grant), true);
  assert.equal(canGrantBreakGlass({ id: 5, is_admin: true }, grant), false, 'no self-grant');
  assert.equal(canGrantBreakGlass(user, grant), false);
  assert.equal(canGrantBreakGlass(admin, null), false);
  assert.equal(canGrantBreakGlass(admin, { status: 'active', user_id: 5 }), false);

  assert.equal(canRevokeBreakGlass(null, grant), false);
  assert.equal(canRevokeBreakGlass(admin, null), false);
  assert.equal(canRevokeBreakGlass(admin, { status: 'expired', user_id: 5 }), false);
  assert.equal(canRevokeBreakGlass(admin, { status: 'active', user_id: 5 }), true);
  assert.equal(canRevokeBreakGlass({ id: 5 }, grant), true, 'the owner may withdraw their own pending request');
  assert.equal(canRevokeBreakGlass({ id: 6 }, grant), false);
});

test('quotaPercent and formatQuotaUsage handle unlimited, invalid and fractional values', () => {
  assert.equal(quotaPercent(5, 10), 50);
  assert.equal(quotaPercent(15, 10), 100);
  assert.equal(quotaPercent(1, 3), 33);
  for (const [used, max] of [[5, 0], [5, -1], [5, 'x'], [5, undefined], [0, 10], [-1, 10], ['x', 10], [undefined, 10]]) assert.equal(quotaPercent(used, max), 0, `${used}/${max}`);
  assert.equal(formatQuotaUsage(3, 10), '3 / 10');
  assert.equal(formatQuotaUsage(1536, 2048, 'MB'), '1536 / 2048 MB');
  assert.equal(formatQuotaUsage(0.1 + 0.2, 2, 'cores'), '0.3 / 2 cores');
  assert.equal(formatQuotaUsage(1.005, 4), '1 / 4', 'fractions are rounded to two decimals');
  assert.equal(formatQuotaUsage(7, 0), '7 (unlimited)');
  assert.equal(formatQuotaUsage(2, undefined, 'MB'), '2 MB (unlimited)');
  assert.equal(formatQuotaUsage('x', 5), '0 / 5', 'a non-number reads as zero');
});

test('buildQuotaBody: blanks mean unlimited, bad numbers are refused', () => {
  assert.deepEqual(buildQuotaBody({ max_containers: '5', max_memory_mb: 2048, max_cpu_cores: '1.5', max_volumes: '' }), {
    body: { max_containers: 5, max_memory_mb: 2048, max_cpu_cores: 1.5, max_volumes: 0 },
  });
  assert.deepEqual(buildQuotaBody(undefined), { body: { max_containers: 0, max_memory_mb: 0, max_cpu_cores: 0, max_volumes: 0 } });
  assert.deepEqual(buildQuotaBody({ max_containers: null, max_volumes: undefined }).body.max_containers, 0);
  for (const bad of [{ max_containers: -1 }, { max_containers: 1.5 }, { max_memory_mb: 'abc' }, { max_cpu_cores: -0.5 }, { max_volumes: Infinity }]) {
    assert.match(buildQuotaBody(bad).error, /^Quota limits must be zero or positive numbers/, JSON.stringify(bad));
  }
});

test('policyDecisionSummary words each decision with pluralisation and warnings', () => {
  assert.equal(policyDecisionSummary(null), '');
  assert.equal(policyDecisionSummary({ decision: 'deny', violations: [1], warnings: [] }), 'Blocked by 1 policy rule.');
  assert.equal(policyDecisionSummary({ decision: 'deny', violations: [1, 2], warnings: [1] }), 'Blocked by 2 policy rules (+1 warning).');
  assert.equal(policyDecisionSummary({ decision: 'deny' }), 'Blocked by 0 policy rules.');
  assert.equal(policyDecisionSummary({ decision: 'deny', violations: [1], warnings: [1, 2] }), 'Blocked by 1 policy rule (+2 warnings).');
  assert.equal(policyDecisionSummary({ decision: 'require_approval', approval_triggers: [1] }), 'Requires approval (1 rule).');
  assert.equal(policyDecisionSummary({ decision: 'require_approval', approval_triggers: [1, 2], warnings: [1] }), 'Requires approval (2 rules) (+1 warning).');
  assert.equal(policyDecisionSummary({ decision: 'require_approval' }), 'Requires approval (0 rules).');
  assert.equal(policyDecisionSummary({ decision: 'warn', warnings: [1] }), 'Allowed with 1 warning.');
  assert.equal(policyDecisionSummary({ decision: 'warn', warnings: [1, 2] }), 'Allowed with 2 warnings.');
  assert.match(policyDecisionSummary({ decision: 'allow' }), /^Allowed .* passes all active policy rules\.$/);
  assert.match(policyDecisionSummary({}), /^Allowed/);
});

test('policyEffectClass groups effects and statuses into badge classes', () => {
  for (const e of ['deny', 'block', 'denied', 'revoked']) assert.equal(policyEffectClass(e), 'badge-error', e);
  for (const e of ['warn', 'require_approval', 'pending', 'expired']) assert.equal(policyEffectClass(e), 'badge-warning', e);
  for (const e of ['allow', 'approved', 'active', 'consumed']) assert.equal(policyEffectClass(e), 'badge-success', e);
  for (const e of ['other', '', undefined]) assert.equal(policyEffectClass(e), 'badge-dim', String(e));
});

test('validateRuleDraft reports the first problem in a rule', () => {
  const ok = { id: 'r1', title: 'T', effect: 'deny', when: { field: 'privileged' } };
  assert.equal(validateRuleDraft(ok), '');
  assert.equal(validateRuleDraft(null), 'Rule payload is required.');
  assert.equal(validateRuleDraft('x'), 'Rule payload is required.');
  assert.match(validateRuleDraft({ ...ok, id: '' }), /^Rule ID must be/);
  assert.match(validateRuleDraft({ ...ok, id: 'x'.repeat(81) }), /^Rule ID must be/);
  assert.equal(validateRuleDraft({ ...ok, id: 'x'.repeat(80) }), '');
  assert.equal(validateRuleDraft({ ...ok, title: ' ' }), 'Rule title is required.');
  assert.equal(validateRuleDraft({ ...ok, effect: 'allow' }), 'Effect must be deny, warn, or require_approval.');
  assert.equal(validateRuleDraft({ ...ok, when: '{bad' }), 'Condition "when" must be valid JSON.');
  assert.equal(validateRuleDraft({ ...ok, when: '[1]' }), 'Condition "when" must be a JSON object.');
  assert.equal(validateRuleDraft({ ...ok, when: 'null' }), 'Condition "when" must be a JSON object.');
  assert.equal(validateRuleDraft({ ...ok, when: undefined }), 'Condition "when" must be a JSON object.');
  assert.equal(validateRuleDraft({ ...ok, when: {} }), 'Condition "when" must specify all, any, not, or field.');
  for (const key of ['all', 'any', 'not', 'field']) assert.equal(validateRuleDraft({ ...ok, when: JSON.stringify({ [key]: [] }) }), '', key);
});

test('validateBreakGlassRequest needs scope, reason and a whole-minute duration up to 8 hours', () => {
  const ok = { scope: 'all-policy', reason: 'incident', duration_minutes: 60 };
  assert.equal(validateBreakGlassRequest(ok), '');
  assert.equal(validateBreakGlassRequest(null), 'Request is required.');
  assert.match(validateBreakGlassRequest({ ...ok, scope: ' ' }), /^Scope is required/);
  assert.match(validateBreakGlassRequest({ ...ok, reason: '' }), /^A justification reason is required/);
  for (const bad of [0, 481, 1.5, 'abc', undefined]) assert.match(validateBreakGlassRequest({ ...ok, duration_minutes: bad }), /^Duration must be a whole number/, String(bad));
  assert.equal(validateBreakGlassRequest({ ...ok, duration_minutes: '480' }), '');
  assert.equal(validateBreakGlassRequest({ ...ok, duration_minutes: 1 }), '');
});

test('buildCreateSimPayload turns the create form into the API request with defaults', () => {
  assert.equal(buildCreateSimPayload(null), null);
  assert.deepEqual(buildCreateSimPayload({}), {
    create_request: { name: '', image: '', command: '', ports: [], env: [], volumes: [], network: 'bridge', restart_policy: 'unless-stopped', memory_mb: 0, cpu_shares: 0 },
  });
  const { create_request: req } = buildCreateSimPayload({
    name: ' web ',
    image: ' nginx ',
    command: ' run ',
    ports: [{ host: '8080', container: '80', proto: 'udp' }, { container: '443' }, { host: '1', container: '2', proto: '' }, { host: '9' }],
    volumes: [{ host: '/a', container: '/b', mode: 'ro' }, { host: '/c', container: '/d' }, { host: '/e' }, { container: '/f' }],
    env: [{ key: 'A', val: '1' }, { key: 'B' }, { val: 'orphan' }],
    network: 'host',
    restart_policy: 'always',
    memory_mb: '512',
    cpu_shares: 'x',
  });
  assert.deepEqual(req.ports, ['8080:80/udp', '443/tcp', '1:2/tcp']);
  assert.deepEqual(req.volumes, ['/a:/b:ro', '/c:/d:rw']);
  assert.deepEqual(req.env, ['A=1', 'B=']);
  assert.deepEqual([req.name, req.image, req.command, req.network, req.restart_policy, req.memory_mb, req.cpu_shares], ['web', 'nginx', 'run', 'host', 'always', 512, 0]);
});

test('buildStackSimPayload needs compose content and fills the optional parts', () => {
  assert.equal(buildStackSimPayload(null), null);
  assert.equal(buildStackSimPayload({ name: 'x' }), null);
  assert.deepEqual(buildStackSimPayload({ compose_content: 'services: {}' }), { stack_name: '', compose_content: 'services: {}', env_content: '' });
  assert.deepEqual(buildStackSimPayload({ name: 's', compose_content: 'c', env_content: 'A=1' }), { stack_name: 's', compose_content: 'c', env_content: 'A=1' });
});
