export function formatDriftBadge(report) {
  if (!report || report.in_sync) return { label: 'In Sync', cls: 'badge-success' };
  const n = Number(report.drifted_count || 0);
  return { label: `${n} drifted`, cls: 'badge-warn' };
}

export function formatBackoffNotice(project) {
  const fails = Number(project?.consecutive_failures || 0);
  if (fails <= 0) return '';
  const mins = Math.min(60, Math.pow(2, fails - 1));
  return `${fails} consecutive failure${fails === 1 ? '' : 's'} · next retry backoff ~${mins}m`;
}

export function scrubCredentialText(text) {
  return String(text ?? '').replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@/g, '$1***:***@');
}

export function parseComposePathsInput(raw) {
  return String(raw ?? '')
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function canApproveGitOpsProject(project, currentUser) {
  if (!project || !currentUser) return false;
  if (project.status !== 'awaiting_approval') return false;
  if (!currentUser.is_admin && !currentUser.can_edit_deployments) return false;
  return Number(project.last_editor_user_id || 0) !== Number(currentUser.id || 0);
}
