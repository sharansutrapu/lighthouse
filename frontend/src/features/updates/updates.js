// Pure helpers for the Updates feature and ContainerTable update badges.
// No Vite/Vue imports so `node --test` can execute every function directly.

const SEMVER_RE = /^v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+._].*)?$/;

export function parseSemver(raw) {
  if (typeof raw !== 'string') return null;
  const m = raw.trim().match(SEMVER_RE);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: m[3] ? Number(m[3]) : 0,
  };
}

export function classifySemverJump(currentTag, newTag) {
  const a = parseSemver(currentTag);
  const b = parseSemver(newTag);
  if (!a || !b) return 'digest';
  if (b.major > a.major) return 'major';
  if (b.major === a.major && b.minor > a.minor) return 'minor';
  if (b.major === a.major && b.minor === a.minor && b.patch > a.patch) return 'patch';
  return 'digest';
}

export function shortDigest(digest) {
  if (typeof digest !== 'string' || !digest.trim()) return '—';
  const clean = digest.trim().replace(/^sha256:/, '');
  return clean.length > 12 ? clean.slice(0, 12) : clean;
}

export function safeExternalURL(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return '';
  try {
    const u = new URL(raw.trim());
    if (u.protocol === 'https:' || u.protocol === 'http:') return u.toString();
  } catch {
    return '';
  }
  return '';
}

export function updateBadgeMeta(item) {
  if (!item || !item.update_available) {
    return { visible: false, label: '', tone: 'dim', jumpLabel: '', releaseNotesUrl: '' };
  }
  const jump = (item.semver_jump || 'digest').toLowerCase();
  let label = 'New digest';
  let tone = 'info';
  if (jump === 'major') {
    label = 'Major update';
    tone = 'error';
  } else if (jump === 'minor') {
    label = 'Minor update';
    tone = 'warning';
  } else if (jump === 'patch') {
    label = 'Patch update';
    tone = 'success';
  }
  return {
    visible: true,
    label,
    tone,
    jumpLabel: jump,
    releaseNotesUrl: safeExternalURL(item.release_notes_url),
  };
}

export function policyModeMeta(mode) {
  switch ((mode || 'notify').toLowerCase()) {
    case 'off':
      return { label: 'Off', tone: 'dim', description: 'Checks disabled for this target.' };
    case 'auto':
      return { label: 'Auto', tone: 'success', description: 'Applies inside maintenance window after cooldown & gate.' };
    case 'approval':
      return { label: 'Approval', tone: 'warning', description: 'Queues an update for a second admin to approve.' };
    case 'notify':
    default:
      return { label: 'Notify', tone: 'info', description: 'Raises attention item & alert when update is available.' };
  }
}

export function pinRuleLabel(pin) {
  switch ((pin || 'none').toLowerCase()) {
    case 'major-lock':
      return 'Lock major (allow minor & patch)';
    case 'minor':
      return 'Lock minor (allow patch & digest)';
    case 'patch':
      return 'Lock patch (digest rebuilds only)';
    case 'none':
    default:
      return 'No pin (all updates)';
  }
}

export function candidateStatusMeta(status) {
  switch (status) {
    case 'available':
      return { label: 'Available', tone: 'info' };
    case 'pending_approval':
      return { label: 'Needs approval', tone: 'warning' };
    case 'blocked_gate':
      return { label: 'Blocked by gate', tone: 'error' };
    case 'held':
      return { label: 'Held by window', tone: 'warning' };
    case 'cooldown':
      return { label: 'In cooldown', tone: 'dim' };
    case 'pinned':
      return { label: 'Pinned', tone: 'dim' };
    case 'applied':
      return { label: 'Applied', tone: 'success' };
    case 'up_to_date':
      return { label: 'Up to date', tone: 'success' };
    case 'dismissed':
      return { label: 'Dismissed', tone: 'dim' };
    case 'error':
      return { label: 'Check error', tone: 'error' };
    default:
      return { label: status || 'Unknown', tone: 'dim' };
  }
}

export function approvalStatusMeta(status) {
  switch (status) {
    case 'pending':
      return { label: 'Pending', tone: 'warning' };
    case 'approved':
    case 'applied':
      return { label: status === 'applied' ? 'Applied' : 'Approved', tone: 'success' };
    case 'denied':
    case 'failed':
      return { label: status === 'denied' ? 'Denied' : 'Failed', tone: 'error' };
    case 'superseded':
      return { label: 'Superseded', tone: 'dim' };
    default:
      return { label: status || 'Unknown', tone: 'dim' };
  }
}

export function canApproveUpdate(approval, currentUser) {
  if (!approval || !currentUser || !currentUser.is_admin) return false;
  if (approval.status !== 'pending') return false;
  const reqId = Number(approval.requested_by_id || 0);
  if (reqId !== 0 && reqId === Number(currentUser.id)) return false;
  return true;
}

// validatePolicyForm mirrors the server's checks on the policy dialog so numeric
// fields cleared by the user are explained instead of failing as a bad payload.
export function validatePolicyForm(form) {
  if (!String(form?.subject ?? '').trim()) return 'Enter a subject (container, stack or label).';
  if (String(form.subject).trim().length > 255) return 'The subject must be at most 255 characters.';
  const cooldown = Number(form.cooldown_hours);
  if (form.cooldown_hours === '' || form.cooldown_hours === null || !Number.isInteger(cooldown) || cooldown < 0 || cooldown > 720) {
    return 'Cooldown must be a whole number of hours from 0 to 720.';
  }
  const timeout = Number(form.health_timeout_seconds);
  if (form.health_timeout_seconds === '' || form.health_timeout_seconds === null || !Number.isInteger(timeout) || timeout < 5 || timeout > 600) {
    return 'Health timeout must be a whole number of seconds from 5 to 600.';
  }
  return '';
}

export function indexUpdateCheckItems(items) {
  const map = {};
  if (!Array.isArray(items)) return map;
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    if (item.container_id) map[item.container_id] = item;
    if (item.container_name) map[item.container_name] = item;
    if (item.subject) map[item.subject] = item;
  }
  return map;
}

export function summarizeGate(gateSummary) {
  if (!gateSummary || !gateSummary.decision) {
    return { label: 'Not checked', tone: 'dim', reasons: [], diffText: '' };
  }
  const d = gateSummary.decision;
  const reasons = Array.isArray(d.reasons) ? d.reasons.map((r) => r.message).filter(Boolean) : [];
  let diffText = '';
  if (gateSummary.diff && gateSummary.diff.available) {
    diffText = `+${gateSummary.diff.new_count} new · -${gateSummary.diff.fixed_count} fixed · ${gateSummary.diff.unchanged_count} unchanged`;
  }
  if (!gateSummary.allowed) {
    return { label: 'Blocked', tone: 'error', reasons, diffText };
  }
  if (!d.scanned) {
    return { label: 'No scan', tone: 'warning', reasons: d.warnings || [], diffText };
  }
  return { label: 'Gate passed', tone: 'success', reasons: [], diffText };
}
