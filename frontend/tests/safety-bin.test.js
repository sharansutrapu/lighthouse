import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import {
  BIN_KIND_FILTERS,
  BIN_NOTES,
  kindLabel,
  formatBinSize,
  expiresInLabel,
  restoreNote,
  restoreConfirmCopy,
  purgeConfirmCopy,
  canViewRecycleBin,
  canStartAfterRestore,
  canPurgeRecycleBin,
  canRestoreEntry,
  restoreBlockedReason,
  binListPath,
  restoreBody,
  parseRestoreOutcome,
  fetchRecycleBin,
  restoreRecycleBinEntry,
  purgeRecycleBinEntry,
} from '../src/features/safety/recycleBin.js';
import { normalizeFeatures, buildRoutes, buildNav, visibleNav } from '../src/features/nav.js';
import safety from '../src/features/safety/index.js';

test('kind filters and labels cover all recycle-bin resource types', () => {
  assert.deepEqual(
    BIN_KIND_FILTERS.map((f) => f.id),
    ['all', 'container', 'stack', 'network', 'volume'],
  );
  assert.equal(kindLabel('container'), 'Container');
  assert.equal(kindLabel('stack'), 'Stack');
  assert.equal(kindLabel('network'), 'Network');
  assert.equal(kindLabel('volume'), 'Volume');
  assert.equal(kindLabel('custom'), 'custom');
  assert.equal(kindLabel(''), 'Item');
});

test('formatBinSize formats positive byte counts and hides empty sizes', () => {
  assert.equal(formatBinSize(0), '—');
  assert.equal(formatBinSize(-10), '—');
  assert.equal(formatBinSize(NaN), '—');
  assert.equal(formatBinSize(undefined), '—');
  assert.equal(formatBinSize(1536), '1.5 KB');
  assert.equal(formatBinSize(5 * 1024 * 1024), '5 MB');
});

test('expiresInLabel formats remaining retention clearly', () => {
  const now = Date.parse('2026-06-01T12:00:00Z');
  assert.equal(expiresInLabel('', now), '');
  assert.equal(expiresInLabel('not-a-date', now), '');
  assert.equal(expiresInLabel('2026-06-01T11:59:00Z', now), 'Expired');
  assert.equal(expiresInLabel('2026-06-01T12:30:00Z', now), 'Expires in <1h');
  assert.equal(expiresInLabel('2026-06-01T20:00:00Z', now), 'Expires in 8h');
  assert.equal(expiresInLabel('2026-06-15T12:00:00Z', now), 'Expires in 14d');
});

test('restore notes and confirmation copy explain what IS and IS NOT restored', () => {
  assert.equal(restoreNote({ kind: 'volume', note: 'Custom server note' }), 'Custom server note');
  assert.match(restoreNote({ kind: 'volume' }), /empty volume/i);
  assert.match(restoreNote({ kind: 'volume' }), /not restored/i);
  assert.match(restoreNote({ kind: 'container' }), /anonymous volumes are not restored/i);
  assert.match(restoreNote({ kind: 'stack' }), /not deployed/i);
  assert.match(restoreNote({ kind: 'network' }), /not reattached/i);
  assert.equal(restoreNote({ kind: 'unknown' }), '');
  assert.ok(BIN_NOTES.volume.includes('gone'));

  const stoppedCopy = restoreConfirmCopy({ kind: 'container', name: 'web' }, false);
  assert.match(stoppedCopy, /"web"/);
  assert.match(stoppedCopy, /left stopped/);
  assert.match(stoppedCopy, /not restored/);

  const startedCopy = restoreConfirmCopy({ kind: 'container', name: 'web' }, true);
  assert.match(startedCopy, /and start it/);

  assert.match(restoreConfirmCopy({ kind: 'stack', name: 'shop' }), /not be deployed/);
  assert.match(restoreConfirmCopy({ kind: 'network', name: 'backend' }), /not reattached/);
  assert.match(restoreConfirmCopy({ kind: 'volume', name: 'pgdata' }), /empty volume "pgdata"/);
  assert.match(restoreConfirmCopy({ kind: 'volume', name: 'pgdata' }), /not be restored/);
  assert.match(restoreConfirmCopy({ name: 'other' }), /Restore "other"/);

  assert.match(purgeConfirmCopy({ kind: 'volume', name: 'pgdata' }), /volume "pgdata"/);
  assert.match(purgeConfirmCopy({ kind: 'volume', name: 'pgdata' }), /cannot be undone/);
});

test('permission and visibility helpers mirror the backend rules', () => {
  assert.equal(canViewRecycleBin(null), false);
  assert.equal(canViewRecycleBin({ id: 4 }), true);

  assert.equal(canStartAfterRestore(null, true), false);
  assert.equal(canStartAfterRestore({ is_admin: true }, false), true);
  assert.equal(canStartAfterRestore({ can_start: true }, true), true);
  assert.equal(canStartAfterRestore({ can_start: true }, false), false);
  assert.equal(canStartAfterRestore({ can_create_deployments: true, can_start: false }, true), false);

  assert.equal(canPurgeRecycleBin(true, { is_admin: false }), true);
  assert.equal(canPurgeRecycleBin(false, { is_admin: true }), false);
  assert.equal(canPurgeRecycleBin({ can_purge: true }, { is_admin: false }), true);
  assert.equal(canPurgeRecycleBin({ can_purge: false }, { is_admin: true }), false);
  assert.equal(canPurgeRecycleBin(null, { is_admin: true }), true);
  assert.equal(canPurgeRecycleBin(null, { is_admin: false }), false);

  assert.equal(canRestoreEntry(null), false);
  assert.equal(canRestoreEntry({ restorable: true, can_restore: true }), true);
  assert.equal(canRestoreEntry({ restorable: false, can_restore: true }), false);
  assert.equal(canRestoreEntry({ restored_at: '2026-01-01T00:00:00Z', can_restore: true }), false);
  assert.equal(canRestoreEntry({ restorable: true, can_restore: false }), false);

  assert.equal(restoreBlockedReason({ restored_at: '2026-01-01T00:00:00Z', can_restore: true }), 'Already restored');
  assert.equal(restoreBlockedReason({ restorable: false, can_restore: true }), 'Already restored');
  assert.equal(restoreBlockedReason({ restorable: true, needs_admin: true, can_restore: false }), 'Administrator required');
  assert.equal(restoreBlockedReason({ restorable: true, needs_admin: false, can_restore: false }), 'No restore permission');
  assert.equal(restoreBlockedReason({ restorable: true, can_restore: true }), '');
});

test('binListPath and restoreBody build exact API requests', () => {
  assert.equal(binListPath(), '/api/recycle-bin');
  assert.equal(binListPath({ kind: 'all', includeRestored: false }), '/api/recycle-bin');
  assert.equal(binListPath({ kind: 'bogus' }), '/api/recycle-bin');
  assert.equal(binListPath({ kind: 'volume' }), '/api/recycle-bin?kind=volume');
  assert.equal(binListPath({ includeRestored: true }), '/api/recycle-bin?restored=1');
  assert.equal(binListPath({ kind: 'container', includeRestored: true, limit: 50 }), '/api/recycle-bin?kind=container&restored=1&limit=50');

  assert.deepEqual(restoreBody({ kind: 'container' }, true), { start: true });
  assert.deepEqual(restoreBody({ kind: 'container' }, false), { start: false });
  assert.deepEqual(restoreBody({ kind: 'volume' }, true), {});
  assert.deepEqual(restoreBody({ kind: 'stack' }, true), {});
});

test('parseRestoreOutcome normalises success, warnings, conflicts, and error explanations', () => {
  const okRes = parseRestoreOutcome({
    ok: true,
    status: 200,
    data: {
      kind: 'container',
      name: 'web',
      id: 'cid-1',
      message: 'Container web was recreated.',
      data_restored: false,
      started: true,
      warnings: ['Could not attach network "extra"'],
    },
  });
  assert.deepEqual(okRes, {
    ok: true,
    message: 'Container web was recreated.',
    warnings: ['Could not attach network "extra"'],
    kind: 'container',
    name: 'web',
    id: 'cid-1',
    stackId: 0,
    started: true,
    dataRestored: false,
    explanation: null,
    conflict: false,
  });

  const conflictRes = parseRestoreOutcome({
    ok: false,
    status: 409,
    error: 'A volume named "pgdata" already exists.',
    data: { error: 'A volume named "pgdata" already exists.' },
  });
  assert.equal(conflictRes.ok, false);
  assert.equal(conflictRes.conflict, true);
  assert.match(conflictRes.message, /already exists/);

  const explainedRes = parseRestoreOutcome({
    ok: false,
    status: 502,
    error: 'Recreating the container failed',
    data: {
      error: 'Recreating the container failed',
      explanation: { code: 'image_missing', title: 'Image missing', cause: 'Not pulled', fix: 'Pull it', severity: 'high' },
    },
  });
  assert.equal(explainedRes.ok, false);
  assert.equal(explainedRes.conflict, false);
  assert.equal(explainedRes.explanation.code, 'image_missing');
});

test('API helper wrappers invoke the injected api function with expected paths and payloads', async () => {
  const calls = [];
  const fakeApi = async (path, opts) => {
    calls.push({ path, opts });
    if (path.endsWith('/restore')) return { ok: true, status: 200, data: { kind: 'stack', name: 'shop', stack_id: 9, message: 'Restored.' } };
    if (opts?.method === 'DELETE') return { ok: true, status: 200, data: { message: 'Entry removed' } };
    return { ok: true, status: 200, data: { entries: [], retention_days: 30, can_purge: true } };
  };

  await fetchRecycleBin(fakeApi, { kind: 'stack', includeRestored: true });
  assert.equal(calls[0].path, '/api/recycle-bin?kind=stack&restored=1');

  const restored = await restoreRecycleBinEntry(fakeApi, { id: 12, kind: 'container' }, true);
  assert.equal(calls[1].path, '/api/recycle-bin/12/restore');
  assert.equal(calls[1].opts.method, 'POST');
  assert.deepEqual(calls[1].opts.body, { start: true });
  assert.equal(restored.ok, true);
  assert.equal(restored.stackId, 9);

  const purged = await purgeRecycleBinEntry(fakeApi, { id: 12, kind: 'container' });
  assert.equal(calls[2].path, '/api/recycle-bin/12');
  assert.equal(calls[2].opts.method, 'DELETE');
  assert.deepEqual(purged, { ok: true, message: 'Entry removed' });

  const missingRestore = await restoreRecycleBinEntry(fakeApi, null, false);
  assert.equal(missingRestore.ok, false);
  const missingPurge = await purgeRecycleBinEntry(fakeApi, {});
  assert.equal(missingPurge.ok, false);
});

test('the safety feature registers /recycle-bin route and a main-section nav entry for logged-in users', () => {
  const features = normalizeFeatures([['safety', safety]]);
  const routes = buildRoutes(features);
  const binRoute = routes.find((r) => r.path === '/recycle-bin');
  assert.ok(binRoute, '/recycle-bin route is registered');
  assert.equal(binRoute.name, 'RecycleBin');
  assert.equal(typeof binRoute.component, 'function', 'route loads lazily');
  assert.deepEqual(binRoute.meta, { requiresAuth: true, layout: 'main', title: 'Recycle Bin' });

  const nav = buildNav(features);
  assert.deepEqual(visibleNav(nav, 'admin', { is_admin: true }, {}), []);
  assert.deepEqual(
    visibleNav(nav, 'main', { is_admin: false }, {}).map((n) => n.to),
    ['/recycle-bin'],
    'any logged-in user can open the recycle bin; backend filters rows',
  );
  assert.deepEqual(
    visibleNav(nav, 'main', { is_admin: true }, {}).map((n) => n.to),
    ['/recycle-bin'],
  );
  assert.deepEqual(visibleNav(nav, 'main', null, {}), []);

  const binNav = nav.find((n) => n.to === '/recycle-bin');
  assert.equal(binNav.label, 'Recycle Bin');
  assert.ok(Array.isArray(binNav.elements) && binNav.elements.length > 0);
  assert.equal(existsSync(new URL('../src/features/safety/RecycleBinView.vue', import.meta.url)), true);
});
