// Pure helpers for the policy, approvals, and break-glass UI.
// Zero Vite-specific imports so node --test runs directly against this file.

export const POLICY_PROFILES = [
  {
    id: 'safe',
    label: 'Safe (Strict)',
    summary: 'Blocks privileged containers, unsafe mounts, unpinned :latest images, missing memory limits, missing healthchecks, and missing ownership labels. Admins are not exempt.',
    adminExemptDefault: false,
  },
  {
    id: 'balanced',
    label: 'Balanced (Default)',
    summary: 'Blocks dangerous host access (privileged, sockets, host namespaces, sensitive mounts) and warns on missing limits, healthchecks, and :latest tags. Requires approval to delete prod resources.',
    adminExemptDefault: false,
  },
  {
    id: 'open',
    label: 'Open (Advisory)',
    summary: 'Warns on risky settings instead of blocking, and exempts administrators by default. Useful for local labs and onboarding.',
    adminExemptDefault: true,
  },
];

export function profileMetadata(profileId) {
  return POLICY_PROFILES.find((p) => p.id === profileId) || POLICY_PROFILES[1];
}

export function canManagePolicy(user) {
  return !!user?.is_admin;
}

export function canSimulatePolicy(user) {
  if (!user) return false;
  return !!(user.is_admin || user.can_start || user.can_create_deployments || user.can_edit_deployments);
}

export function canApproveRequest(user, req, teamApproversEnabled = false) {
  if (!user || !req || req.status !== 'pending') return false;
  if (req.requester_user_id === user.id) return false;
  if (user.is_admin) return true;
  if (teamApproversEnabled && req.owner_team_id && user.team_id && user.team_id === req.owner_team_id) {
    return true;
  }
  return false;
}

export function canGrantBreakGlass(user, grant) {
  if (!user?.is_admin || !grant || grant.status !== 'pending') return false;
  return grant.user_id !== user.id;
}

export function canRevokeBreakGlass(user, grant) {
  if (!user || !grant) return false;
  if (grant.status !== 'active' && grant.status !== 'pending') return false;
  return !!user.is_admin || grant.user_id === user.id;
}

export function quotaPercent(used, max) {
  const limit = Number(max);
  if (!Number.isFinite(limit) || limit <= 0) return 0;
  const amount = Number(used);
  if (!Number.isFinite(amount) || amount <= 0) return 0;
  return Math.min(100, Math.round((amount / limit) * 100));
}

// formatAmount shows whole numbers as they are and fractions with at most two
// decimals, so a CPU sum such as 0.1 + 0.2 never reads 0.30000000000000004.
function formatAmount(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return '0';
  return Number.isInteger(n) ? String(n) : String(Number(n.toFixed(2)));
}

export function formatQuotaUsage(used, max, unit = '') {
  const suffix = unit ? ` ${unit}` : '';
  if (!max || max <= 0) return `${formatAmount(used)}${suffix} (unlimited)`;
  return `${formatAmount(used)} / ${formatAmount(max)}${suffix}`;
}

// buildQuotaBody turns the quota inputs of one team into the PUT body. A cleared
// input counts as 0 (unlimited); anything negative or not a number is refused.
export function buildQuotaBody(edit) {
  const read = (value, whole) => {
    if (value === '' || value === null || value === undefined) return 0;
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0 || (whole && !Number.isInteger(n))) return null;
    return n;
  };
  const body = {
    max_containers: read(edit?.max_containers, true),
    max_memory_mb: read(edit?.max_memory_mb, true),
    max_cpu_cores: read(edit?.max_cpu_cores, false),
    max_volumes: read(edit?.max_volumes, true),
  };
  if (Object.values(body).some((v) => v === null)) {
    return { error: 'Quota limits must be zero or positive numbers (whole numbers except CPU cores).' };
  }
  return { body };
}

export function policyDecisionSummary(sim) {
  if (!sim) return '';
  const violations = sim.violations?.length || 0;
  const warnings = sim.warnings?.length || 0;
  const approvals = sim.approval_triggers?.length || 0;
  switch (sim.decision) {
    case 'deny':
      return `Blocked by ${violations} policy rule${violations === 1 ? '' : 's'}${warnings ? ` (+${warnings} warning${warnings === 1 ? '' : 's'})` : ''}.`;
    case 'require_approval':
      return `Requires approval (${approvals} rule${approvals === 1 ? '' : 's'})${warnings ? ` (+${warnings} warning${warnings === 1 ? '' : 's'})` : ''}.`;
    case 'warn':
      return `Allowed with ${warnings} warning${warnings === 1 ? '' : 's'}.`;
    default:
      return 'Allowed — passes all active policy rules.';
  }
}

export function policyEffectClass(effect) {
  switch (effect) {
    case 'deny':
    case 'block':
    case 'denied':
    case 'revoked':
      return 'badge-error';
    case 'warn':
    case 'require_approval':
    case 'pending':
    case 'expired':
      return 'badge-warning';
    case 'allow':
    case 'approved':
    case 'active':
    case 'consumed':
      return 'badge-success';
    default:
      return 'badge-dim';
  }
}

export function validateRuleDraft(draft) {
  if (!draft || typeof draft !== 'object') return 'Rule payload is required.';
  const id = String(draft.id || '').trim();
  if (!id || id.length > 80) return 'Rule ID must be 1–80 characters.';
  if (!String(draft.title || '').trim()) return 'Rule title is required.';
  if (!['deny', 'warn', 'require_approval'].includes(draft.effect)) {
    return 'Effect must be deny, warn, or require_approval.';
  }
  let whenObj = draft.when;
  if (typeof whenObj === 'string') {
    try {
      whenObj = JSON.parse(whenObj);
    } catch {
      return 'Condition "when" must be valid JSON.';
    }
  }
  if (!whenObj || typeof whenObj !== 'object' || Array.isArray(whenObj)) {
    return 'Condition "when" must be a JSON object.';
  }
  if (!whenObj.all && !whenObj.any && !whenObj.not && !whenObj.field) {
    return 'Condition "when" must specify all, any, not, or field.';
  }
  return '';
}

export function validateBreakGlassRequest(req) {
  if (!req || typeof req !== 'object') return 'Request is required.';
  if (!String(req.scope || '').trim()) return 'Scope is required (e.g. "all-policy" or rule IDs).';
  if (!String(req.reason || '').trim()) return 'A justification reason is required.';
  const mins = Number(req.duration_minutes);
  if (!Number.isInteger(mins) || mins < 1 || mins > 480) {
    return 'Duration must be a whole number of minutes between 1 and 480 (8 hours max).';
  }
  return '';
}

export function buildCreateSimPayload(form) {
  if (!form) return null;
  const ports = (form.ports || [])
    .filter((p) => p.container)
    .map((p) => (p.host ? `${p.host}:${p.container}/${p.proto || 'tcp'}` : `${p.container}/${p.proto || 'tcp'}`));
  const volumes = (form.volumes || [])
    .filter((v) => v.host && v.container)
    .map((v) => `${v.host}:${v.container}:${v.mode || 'rw'}`);
  const env = (form.env || [])
    .filter((e) => e.key)
    .map((e) => `${e.key}=${e.val || ''}`);
  return {
    create_request: {
      name: (form.name || '').trim(),
      image: (form.image || '').trim(),
      command: (form.command || '').trim(),
      ports,
      env,
      volumes,
      network: form.network || 'bridge',
      restart_policy: form.restart_policy || 'unless-stopped',
      memory_mb: Number(form.memory_mb) || 0,
      cpu_shares: Number(form.cpu_shares) || 0,
    },
  };
}

export function buildStackSimPayload(stack) {
  if (!stack || !stack.compose_content) return null;
  return {
    stack_name: stack.name || '',
    compose_content: stack.compose_content || '',
    env_content: stack.env_content || '',
  };
}
