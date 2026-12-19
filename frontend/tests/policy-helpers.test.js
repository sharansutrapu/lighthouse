import test from 'node:test';
import assert from 'node:assert/strict';
import {
  POLICY_PROFILES,
  profileMetadata,
  canManagePolicy,
  canSimulatePolicy,
  canApproveRequest,
  canGrantBreakGlass,
  canRevokeBreakGlass,
  quotaPercent,
  formatQuotaUsage,
  policyDecisionSummary,
  policyEffectClass,
  validateRuleDraft,
  validateBreakGlassRequest,
  buildCreateSimPayload,
  buildStackSimPayload,
  buildQuotaBody,
} from '../src/features/policy/helpers.js';

test('quota usage hides floating-point noise and quota bodies reject bad input', () => {
  assert.equal(formatQuotaUsage(0.1 + 0.2, 2, 'cores'), '0.3 / 2 cores');
  assert.equal(formatQuotaUsage(1.256, 0, 'cores'), '1.26 cores (unlimited)');
  assert.equal(quotaPercent(NaN, 4), 0);
  assert.equal(quotaPercent(2, NaN), 0);
  assert.deepEqual(buildQuotaBody({ max_containers: '', max_memory_mb: 512, max_cpu_cores: 0.5, max_volumes: 3 }), {
    body: { max_containers: 0, max_memory_mb: 512, max_cpu_cores: 0.5, max_volumes: 3 },
  });
  assert.match(buildQuotaBody({ max_containers: -1 }).error, /zero or positive/);
  assert.match(buildQuotaBody({ max_volumes: 1.5 }).error, /whole numbers/);
  assert.match(buildQuotaBody({ max_memory_mb: 'abc' }).error, /zero or positive/);
});

test('break-glass duration must be a whole number of minutes', () => {
  assert.match(validateBreakGlassRequest({ scope: 'all-policy', reason: 'fix', duration_minutes: 1.5 }), /whole number/);
  assert.match(validateBreakGlassRequest({ scope: 'all-policy', reason: 'fix', duration_minutes: '' }), /1 and 480/);
});

test('profileMetadata returns known profile details with balanced fallback', () => {
  assert.equal(POLICY_PROFILES.length, 3);
  assert.equal(profileMetadata('safe').adminExemptDefault, false);
  assert.equal(profileMetadata('open').adminExemptDefault, true);
  assert.equal(profileMetadata('unknown').id, 'balanced');
});

test('permission and approval helpers prevent self-approval and enforce roles', () => {
  const admin = { id: 1, is_admin: true, team_id: 10 };
  const teammate = { id: 2, is_admin: false, team_id: 10, can_start: true };
  const outsider = { id: 3, is_admin: false, team_id: 20, can_view_system_health: true };

  assert.equal(canManagePolicy(admin), true);
  assert.equal(canManagePolicy(teammate), false);
  assert.equal(canSimulatePolicy(teammate), true);
  assert.equal(canSimulatePolicy(outsider), false);

  const req = { id: 7, requester_user_id: 2, owner_team_id: 10, status: 'pending' };
  assert.equal(canApproveRequest(teammate, req, true), false, 'never self-approve');
  assert.equal(canApproveRequest(admin, req, false), true);
  assert.equal(canApproveRequest(outsider, req, true), false);
  assert.equal(canApproveRequest({ id: 4, is_admin: false, team_id: 10 }, req, true), true);
  assert.equal(canApproveRequest({ id: 4, is_admin: false, team_id: 10 }, req, false), false);
  assert.equal(canApproveRequest(admin, { ...req, status: 'approved' }, false), false);
});

test('break-glass helpers enforce non-self grant and revoke rights', () => {
  const admin = { id: 1, is_admin: true };
  const user = { id: 5, is_admin: false };
  const pendingFromUser = { id: 1, user_id: 5, status: 'pending' };
  const pendingFromAdmin = { id: 2, user_id: 1, status: 'pending' };
  const activeFromUser = { id: 3, user_id: 5, status: 'active' };

  assert.equal(canGrantBreakGlass(admin, pendingFromUser), true);
  assert.equal(canGrantBreakGlass(admin, pendingFromAdmin), false, 'admin cannot self-grant');
  assert.equal(canGrantBreakGlass(user, pendingFromUser), false);
  assert.equal(canRevokeBreakGlass(user, activeFromUser), true);
  assert.equal(canRevokeBreakGlass(admin, activeFromUser), true);
  assert.equal(canRevokeBreakGlass({ id: 9, is_admin: false }, activeFromUser), false);
});

test('quota and decision formatting helpers', () => {
  assert.equal(quotaPercent(3, 6), 50);
  assert.equal(quotaPercent(9, 6), 100);
  assert.equal(quotaPercent(5, 0), 0);
  assert.equal(formatQuotaUsage(256, 512, 'MB'), '256 / 512 MB');
  assert.equal(formatQuotaUsage(2, 0), '2 (unlimited)');

  assert.match(policyDecisionSummary({ decision: 'deny', violations: [{}, {}], warnings: [{}] }), /Blocked by 2 policy rules/);
  assert.match(policyDecisionSummary({ decision: 'require_approval', approval_triggers: [{}] }), /Requires approval \(1 rule\)/);
  assert.match(policyDecisionSummary({ decision: 'warn', warnings: [{}] }), /Allowed with 1 warning/);
  assert.match(policyDecisionSummary({ decision: 'allow' }), /Allowed/);

  assert.equal(policyEffectClass('deny'), 'badge-error');
  assert.equal(policyEffectClass('warn'), 'badge-warning');
  assert.equal(policyEffectClass('approved'), 'badge-success');
});

test('rule draft and break-glass request validation', () => {
  assert.equal(validateRuleDraft({ id: '', title: 'x', effect: 'deny', when: {} }), 'Rule ID must be 1–80 characters.');
  assert.equal(validateRuleDraft({ id: 'r1', title: 't', effect: 'bad', when: {} }), 'Effect must be deny, warn, or require_approval.');
  assert.equal(validateRuleDraft({ id: 'r1', title: 't', effect: 'deny', when: '{bad' }), 'Condition "when" must be valid JSON.');
  assert.equal(validateRuleDraft({ id: 'r1', title: 't', effect: 'deny', when: '{"field":"privileged","op":"equals","value":true}' }), '');

  assert.match(validateBreakGlassRequest({ scope: '', reason: 'x', duration_minutes: 30 }), /Scope/);
  assert.match(validateBreakGlassRequest({ scope: 'all-policy', reason: '', duration_minutes: 30 }), /reason/);
  assert.match(validateBreakGlassRequest({ scope: 'all-policy', reason: 'fix', duration_minutes: 481 }), /480/);
  assert.equal(validateBreakGlassRequest({ scope: 'all-policy', reason: 'incident', duration_minutes: 120 }), '');
});

test('simulation payload builders normalize form and stack inputs', () => {
  const createPayload = buildCreateSimPayload({
    name: ' web ',
    image: ' nginx:1.25 ',
    command: ' nginx ',
    ports: [{ host: '8080', container: '80', proto: 'tcp' }],
    volumes: [{ host: '/srv/app', container: '/app', mode: 'ro' }],
    env: [{ key: 'PORT', val: '80' }],
    network: 'bridge',
    restart_policy: 'always',
    memory_mb: '256',
    cpu_shares: 512,
  });
  assert.deepEqual(createPayload, {
    create_request: {
      name: 'web',
      image: 'nginx:1.25',
      command: 'nginx',
      ports: ['8080:80/tcp'],
      env: ['PORT=80'],
      volumes: ['/srv/app:/app:ro'],
      network: 'bridge',
      restart_policy: 'always',
      memory_mb: 256,
      cpu_shares: 512,
    },
  });

  assert.equal(buildStackSimPayload(null), null);
  assert.deepEqual(buildStackSimPayload({ name: 'shop', compose_content: 'services: {}', env_content: 'A=1' }), {
    stack_name: 'shop',
    compose_content: 'services: {}',
    env_content: 'A=1',
  });
});
