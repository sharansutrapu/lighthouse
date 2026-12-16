// Pure helpers for the stack panels (history, checks). No Vue or browser
// imports, so they can be unit-tested with `node --test`.
import { plural } from '../_shared/format.js';

// Permission mirrors of the backend's stack rules. They only decide what to
// show; the server re-checks every request against the live account.
export const canViewStacks = (u) =>
  !!u && !!(u.is_admin || u.can_create_deployments || u.can_edit_deployments || u.can_delete_deployments || u.can_start || u.can_stop || u.can_restart);
export const canEditStacks = (u) => !!u && !!(u.is_admin || u.can_edit_deployments);
export const canDeployStacks = (u) => !!u && !!(u.is_admin || u.can_create_deployments);
// Only editors and admins may read a stack's .env content.
export const canReadStackSecrets = canEditStacks;
// Whoever may create or edit deployments may ask for a check; the server decides.
export const canCheckStacks = (u) => !!u && !!(u.is_admin || u.can_create_deployments || u.can_edit_deployments);

// preflightRequest builds the body of POST /api/preflight/stack. Editors send
// what is in the editor, so unsaved changes are checked too; everyone else can
// only check what is stored (the server refuses anything else).
export function preflightRequest(stack, user) {
  if (!stack || !stack.id) return null;
  const body = { stack_id: stack.id };
  if (canEditStacks(user)) {
    body.compose_content = stack.compose_content || '';
    body.env_content = stack.env_content || '';
  }
  return body;
}

// preflightSummary is the one-line verdict above the findings.
export function preflightSummary(result) {
  if (!result) return '';
  const { block = 0, warn = 0, info = 0 } = result.counts || {};
  if (!block && !warn) return info ? `No problems found (${plural(info, 'note')}).` : 'No problems found.';
  const parts = [];
  if (block) parts.push(plural(block, 'blocking problem'));
  if (warn) parts.push(plural(warn, 'warning'));
  if (info) parts.push(plural(info, 'note'));
  return parts.join(', ');
}

// planGroups turns the recreate preview into labelled lists, leaving out the
// empty ones.
export function planGroups(plan) {
  if (!plan) return [];
  const recreated = (plan.recreated || []).map((c) => (c.changes && c.changes.length ? `${c.service} (${c.changes.join('; ')})` : c.service));
  return [
    { key: 'recreated', label: 'Will be recreated', items: recreated },
    { key: 'created', label: 'Will be created', items: plan.created || [] },
    { key: 'removed', label: 'Will be stopped and removed', items: plan.removed || [] },
    { key: 'unchanged', label: 'Stays as it is', items: plan.unchanged || [] },
  ].filter((g) => g.items.length);
}

const SOURCE_LABELS = {
  create: 'Created',
  save: 'Saved',
  deploy: 'Deployed',
  rollback: 'Restored',
};

export function sourceLabel(source) {
  return SOURCE_LABELS[source] || 'Changed';
}

// markerLabel names the "this is what runs" badge. A revision is the running
// one only while the stack is up; otherwise it is merely the last one deployed.
export function markerLabel(rev, stackStatus) {
  if (!rev || !rev.running) return rev && rev.deployed ? 'deployed' : '';
  return stackStatus === 'running' || stackStatus === 'partial' ? 'running' : 'last deployed';
}

// diffRows flattens the hunks of a TextDiff into table rows: one header row per
// hunk followed by its lines.
export function diffRows(diff) {
  const rows = [];
  for (const h of (diff && diff.hunks) || []) {
    rows.push({
      type: 'hunk',
      key: `h-${h.old_start}-${h.new_start}`,
      text: `@@ -${h.old_start},${h.old_lines} +${h.new_start},${h.new_lines} @@`,
    });
    (h.lines || []).forEach((l, i) => {
      rows.push({
        type: l.op,
        key: `l-${h.old_start}-${h.new_start}-${i}`,
        old: l.old || '',
        new: l.new || '',
        sign: l.op === 'add' ? '+' : l.op === 'del' ? '-' : ' ',
        text: l.text,
      });
    });
  }
  return rows;
}

// diffSummary is the one-line caption above a diff.
export function diffSummary(diff) {
  if (!diff) return '';
  if (diff.identical) return 'No differences';
  if (!diff.added && !diff.removed) return diff.note || 'No line differences';
  const base = `+${diff.added} -${diff.removed} lines`;
  return diff.approximate ? `${base} (too large to align exactly; shown as a full replacement)` : base;
}

// rollbackNotice explains the outcome of a restore (optionally with a deploy)
// in one sentence for the status line.
export function rollbackNotice(resp, wantedDeploy) {
  if (!resp) return '';
  const base = resp.unchanged
    ? 'The stack already had exactly this content.'
    : `Restored as revision #${resp.revision ? resp.revision.revision : '?'}.`;
  if (!wantedDeploy) return base;
  const status = resp.deploy && resp.deploy.run ? resp.deploy.run.status : '';
  if (status === 'succeeded') return `${base} Deployed.`;
  if (status === 'blocked') return `${base} The deploy was blocked: ${resp.deploy.run.message}`;
  if (status === 'denied') return `${base} The deploy was not permitted: ${resp.deploy.run.message}`;
  return `${base} The deploy failed${resp.deploy && resp.deploy.run && resp.deploy.run.message ? `: ${resp.deploy.run.message}` : '.'}`;
}
