// Pure helpers for the Recycle Bin view. No Vue or browser imports, so they
// can be unit-tested with `node --test`.
import { formatBytes } from './prune.js';

const VALID_KINDS = new Set(['container', 'stack', 'network', 'volume']);

export const BIN_KIND_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'container', label: 'Containers' },
  { id: 'stack', label: 'Stacks' },
  { id: 'network', label: 'Networks' },
  { id: 'volume', label: 'Volumes' },
];

export const KIND_LABELS = {
  container: 'Container',
  stack: 'Stack',
  network: 'Network',
  volume: 'Volume',
};

// Plain-language notes matching the backend's binNote() so every entry says
// clearly what comes back and what does not.
export const BIN_NOTES = {
  container:
    'Recreated from its saved settings. Files that only lived inside the container and the contents of anonymous volumes are not restored; named volumes and bind mounts are attached again if they still exist.',
  stack:
    'The stack definition (compose file and .env) comes back. It is not deployed, and volumes removed with it are not restored.',
  network: 'The network is recreated with its saved settings. Containers are not reattached.',
  volume:
    'An empty volume with the same name, driver and labels is created. The data that was in it is gone and is not restored.',
};

/**
 * Returns a human-readable label for a recycle-bin entry kind.
 */
export function kindLabel(kind) {
  return KIND_LABELS[kind] || (kind ? String(kind) : 'Item');
}

/**
 * Formats an entry's stored size in bytes, returning an em dash when zero or absent.
 */
export function formatBinSize(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '—';
  return formatBytes(bytes);
}

/**
 * Formats the time remaining until an entry expires from the recycle bin.
 */
export function expiresInLabel(expiresAt, now = Date.now()) {
  const t = expiresAt instanceof Date ? expiresAt.getTime() : Date.parse(expiresAt);
  if (Number.isNaN(t)) return '';
  const diffMs = t - now;
  if (diffMs <= 0) return 'Expired';
  const hours = Math.floor(diffMs / 3600000);
  if (hours < 1) return 'Expires in <1h';
  if (hours < 48) return `Expires in ${hours}h`;
  return `Expires in ${Math.round(hours / 24)}d`;
}

/**
 * Returns the plain-language explanation of what restoring this entry does.
 */
export function restoreNote(entry) {
  if (entry && typeof entry.note === 'string' && entry.note.trim()) return entry.note;
  return BIN_NOTES[entry?.kind] || '';
}

/**
 * Builds the confirmation message shown before restoring an entry.
 */
export function restoreConfirmCopy(entry, startAfterRestore = false) {
  const name = entry?.name || 'this entry';
  switch (entry?.kind) {
    case 'container':
      return `Recreate container "${name}" from its saved settings${
        startAfterRestore ? ' and start it' : ' (left stopped)'
      }. Files that lived only inside the container and anonymous volume contents are not restored.`;
    case 'stack':
      return `Restore stack definition "${name}" (docker-compose.yml and .env) as stopped. It will not be deployed automatically, and any removed volumes stay gone.`;
    case 'network':
      return `Recreate network "${name}" with its saved settings. Existing containers are not reattached automatically.`;
    case 'volume':
      return `Recreate empty volume "${name}" with its saved driver and labels. All data that was in this volume is gone and will not be restored.`;
    default:
      return `Restore "${name}" from the recycle bin?`;
  }
}

/**
 * Builds the confirmation message shown before permanently purging an entry.
 */
export function purgeConfirmCopy(entry) {
  const label = kindLabel(entry?.kind).toLowerCase();
  const name = entry?.name || 'this entry';
  return `Permanently remove ${label} "${name}" from the recycle bin? This cannot be undone.`;
}

/**
 * Mirrors GET /api/recycle-bin access: every active signed-in user may open
 * the recycle bin (the server filters rows to what the caller may see).
 */
export function canViewRecycleBin(user) {
  return !!user;
}

/**
 * Mirrors the backend rule for starting a restored container: administrators
 * always may, and non-admins need both their can_start flag and allow_start.
 */
export function canStartAfterRestore(user, envAllowStart = true) {
  return !!user && (!!user.is_admin || (!!user.can_start && envAllowStart !== false));
}

/**
 * Determines whether the Purge action should be visible, preferring the
 * server's `can_purge` flag when present and falling back to `user.is_admin`.
 */
export function canPurgeRecycleBin(responseOrFlag, user) {
  if (typeof responseOrFlag === 'boolean') return responseOrFlag;
  if (responseOrFlag && typeof responseOrFlag.can_purge === 'boolean') return responseOrFlag.can_purge;
  return !!user?.is_admin;
}

/**
 * Returns true only when the entry has not yet been restored and the caller
 * has permission to restore it.
 */
export function canRestoreEntry(entry) {
  if (!entry) return false;
  const restorable = entry.restorable !== undefined ? !!entry.restorable : !entry.restored_at;
  return restorable && !!entry.can_restore;
}

/**
 * Explains why a recycle-bin entry cannot be restored right now.
 */
export function restoreBlockedReason(entry) {
  if (!entry) return '';
  if (entry.restorable === false || entry.restored_at) return 'Already restored';
  if (entry.needs_admin && !entry.can_restore) return 'Administrator required';
  if (!entry.can_restore) return 'No restore permission';
  return '';
}

/**
 * Builds the GET /api/recycle-bin URL for the active filter state.
 */
export function binListPath({ kind = 'all', includeRestored = false, limit } = {}) {
  const params = new URLSearchParams();
  if (kind && kind !== 'all' && VALID_KINDS.has(kind)) {
    params.set('kind', kind);
  }
  if (includeRestored) {
    params.set('restored', '1');
  }
  if (Number.isInteger(limit) && limit > 0) {
    params.set('limit', String(limit));
  }
  const qs = params.toString();
  return qs ? `/api/recycle-bin?${qs}` : '/api/recycle-bin';
}

/**
 * Builds the POST /api/recycle-bin/:id/restore request body.
 */
export function restoreBody(entry, startAfterRestore = false) {
  if (entry?.kind === 'container') {
    return { start: !!startAfterRestore };
  }
  return {};
}

/**
 * Normalises the response of POST /api/recycle-bin/:id/restore into an
 * outcome object for the UI.
 */
export function parseRestoreOutcome(res) {
  const d = (res && res.data) || {};
  if (res && res.ok) {
    return {
      ok: true,
      message: d.message || 'Restored from the recycle bin.',
      warnings: Array.isArray(d.warnings) ? d.warnings : [],
      kind: d.kind || '',
      name: d.name || '',
      id: d.id || '',
      stackId: d.stack_id || 0,
      started: !!d.started,
      dataRestored: !!d.data_restored,
      explanation: null,
      conflict: false,
    };
  }
  return {
    ok: false,
    message: (res && res.error) || d.error || 'Could not restore entry.',
    warnings: [],
    kind: '',
    name: '',
    id: '',
    stackId: 0,
    started: false,
    dataRestored: false,
    explanation: d.explanation || null,
    conflict: res?.status === 409,
  };
}

/**
 * Fetches recycle-bin entries through the provided `api` helper.
 */
export function fetchRecycleBin(apiFn, opts = {}) {
  return apiFn(binListPath(opts));
}

/**
 * Restores one recycle-bin entry through the provided `api` helper and returns
 * a normalised outcome.
 */
export async function restoreRecycleBinEntry(apiFn, entry, startAfterRestore = false) {
  if (!entry || !entry.id) {
    return parseRestoreOutcome({ ok: false, status: 0, data: null, error: 'Missing entry ID.' });
  }
  const res = await apiFn(`/api/recycle-bin/${encodeURIComponent(entry.id)}/restore`, {
    method: 'POST',
    body: restoreBody(entry, startAfterRestore),
  });
  return parseRestoreOutcome(res);
}

/**
 * Permanently deletes one recycle-bin entry through the provided `api` helper.
 */
export async function purgeRecycleBinEntry(apiFn, entry) {
  if (!entry || !entry.id) {
    return { ok: false, message: 'Missing entry ID.' };
  }
  const res = await apiFn(`/api/recycle-bin/${encodeURIComponent(entry.id)}`, { method: 'DELETE' });
  if (res && res.ok) {
    return { ok: true, message: (res.data && res.data.message) || 'Entry removed from the recycle bin.' };
  }
  return { ok: false, message: (res && res.error) || 'Could not remove entry.' };
}
