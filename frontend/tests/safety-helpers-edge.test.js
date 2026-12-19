import test from 'node:test';
import assert from 'node:assert/strict';
import {
  expiresInLabel,
  parseRestoreOutcome,
  purgeConfirmCopy,
  purgeRecycleBinEntry,
  restoreConfirmCopy,
  restoreRecycleBinEntry,
} from '../src/features/safety/recycleBin.js';
import {
  diffRows,
  diffSummary,
  markerLabel,
  planGroups,
  preflightRequest,
  preflightSummary,
  rollbackNotice,
  sourceLabel,
} from '../src/features/safety/stacks.js';

const HOUR = 3600000;
const NOW = Date.parse('2026-06-03T12:00:00Z');

test('expiresInLabel accepts dates, strings and reports the remaining time', () => {
  assert.equal(expiresInLabel('garbage', NOW), '');
  assert.equal(expiresInLabel(new Date(NOW - 1), NOW), 'Expired');
  assert.equal(expiresInLabel(new Date(NOW + 30 * 60000), NOW), 'Expires in <1h');
  assert.equal(expiresInLabel(new Date(NOW + 5 * HOUR + 1000), NOW), 'Expires in 5h');
  assert.equal(expiresInLabel(new Date(NOW + 47 * HOUR + 1000).toISOString(), NOW), 'Expires in 47h');
  assert.equal(expiresInLabel(new Date(NOW + 72 * HOUR + 1000).toISOString(), NOW), 'Expires in 3d');
  assert.equal(typeof expiresInLabel(new Date(Date.now() + 5 * HOUR + 60000)), 'string');
});

test('confirmation copy names the entry and falls back to "this entry"', () => {
  assert.match(restoreConfirmCopy({ kind: 'container', name: 'web' }, true), /^Recreate container "web" from its saved settings and start it\./);
  assert.match(restoreConfirmCopy({ kind: 'container', name: 'web' }), /\(left stopped\)/);
  assert.match(restoreConfirmCopy({ kind: 'container' }), /"this entry"/);
  assert.match(restoreConfirmCopy({ kind: 'stack', name: 's' }), /^Restore stack definition "s"/);
  assert.match(restoreConfirmCopy({ kind: 'network', name: 'n' }), /^Recreate network "n"/);
  assert.match(restoreConfirmCopy({ kind: 'volume', name: 'v' }), /^Recreate empty volume "v"/);
  assert.equal(restoreConfirmCopy({ kind: 'other', name: 'x' }), 'Restore "x" from the recycle bin?');
  assert.equal(restoreConfirmCopy(undefined), 'Restore "this entry" from the recycle bin?');
  assert.match(purgeConfirmCopy({ kind: 'container', name: 'web' }), /^Permanently remove container "web" from the recycle bin\?/);
  assert.match(purgeConfirmCopy(undefined), /"this entry"/);
});

test('parseRestoreOutcome normalises success and failure answers', () => {
  const ok = parseRestoreOutcome({ ok: true, data: { message: 'Done', warnings: ['w'], kind: 'container', name: 'web', id: 'abc', stack_id: 4, started: 1, data_restored: 1 } });
  assert.deepEqual(ok, { ok: true, message: 'Done', warnings: ['w'], kind: 'container', name: 'web', id: 'abc', stackId: 4, started: true, dataRestored: true, explanation: null, conflict: false });
  const bare = parseRestoreOutcome({ ok: true });
  assert.deepEqual([bare.message, bare.warnings, bare.kind, bare.name, bare.id, bare.stackId, bare.started, bare.dataRestored], ['Restored from the recycle bin.', [], '', '', '', 0, false, false]);
  assert.deepEqual(parseRestoreOutcome({ ok: true, data: { warnings: 'x' } }).warnings, []);
  assert.equal(parseRestoreOutcome({ ok: false, error: 'nope', data: { error: 'ignored' } }).message, 'nope');
  assert.equal(parseRestoreOutcome({ ok: false, data: { error: 'from body' } }).message, 'from body');
  assert.equal(parseRestoreOutcome({ ok: false }).message, 'Could not restore entry.');
  assert.equal(parseRestoreOutcome(undefined).message, 'Could not restore entry.');
  const conflict = parseRestoreOutcome({ ok: false, status: 409, error: 'exists', data: { explanation: { title: 't' } } });
  assert.deepEqual([conflict.conflict, conflict.explanation], [true, { title: 't' }]);
  assert.equal(parseRestoreOutcome({ ok: false, status: 500 }).conflict, false);
});

test('restore and purge send the right requests and report missing ids', async () => {
  const calls = [];
  const apiFn = async (path, init) => {
    calls.push([path, init]);
    return calls.length === 1 ? { ok: true, data: { message: 'Restored!' } } : { ok: false, error: 'boom' };
  };
  assert.equal((await restoreRecycleBinEntry(apiFn, { id: 'a/b', kind: 'container' }, true)).message, 'Restored!');
  assert.deepEqual(calls[0], ['/api/recycle-bin/a%2Fb/restore', { method: 'POST', body: { start: true } }]);
  assert.equal((await restoreRecycleBinEntry(apiFn, { id: 'x', kind: 'stack' })).ok, false);
  assert.deepEqual(calls[1][1].body, {}, 'only containers carry a start flag');
  assert.equal((await restoreRecycleBinEntry(apiFn, null)).message, 'Missing entry ID.');
  assert.equal((await restoreRecycleBinEntry(apiFn, {})).ok, false);
  assert.equal(calls.length, 2, 'nothing is sent without an id');

  const purges = [];
  const purgeApi = async (path, init) => {
    purges.push([path, init]);
    return purges.length === 1 ? { ok: true, data: { message: 'Gone' } } : purges.length === 2 ? { ok: true } : { ok: false };
  };
  assert.deepEqual(await purgeRecycleBinEntry(purgeApi, { id: 'a b' }), { ok: true, message: 'Gone' });
  assert.deepEqual(purges[0], ['/api/recycle-bin/a%20b', { method: 'DELETE' }]);
  assert.deepEqual(await purgeRecycleBinEntry(purgeApi, { id: 'c' }), { ok: true, message: 'Entry removed from the recycle bin.' });
  assert.deepEqual(await purgeRecycleBinEntry(purgeApi, { id: 'd' }), { ok: false, message: 'Could not remove entry.' });
  assert.deepEqual(await purgeRecycleBinEntry(async () => ({ ok: false, error: 'denied' }), { id: 'e' }), { ok: false, message: 'denied' });
  assert.deepEqual(await purgeRecycleBinEntry(purgeApi, null), { ok: false, message: 'Missing entry ID.' });
});

test('preflightRequest sends editor content only for editors', () => {
  const stack = { id: 3, compose_content: 'services: {}', env_content: 'A=1' };
  assert.equal(preflightRequest(null, { is_admin: true }), null);
  assert.equal(preflightRequest({}, { is_admin: true }), null);
  assert.deepEqual(preflightRequest(stack, { can_start: true }), { stack_id: 3 });
  assert.deepEqual(preflightRequest(stack, { can_edit_deployments: true }), { stack_id: 3, compose_content: 'services: {}', env_content: 'A=1' });
  assert.deepEqual(preflightRequest({ id: 1 }, { is_admin: true }), { stack_id: 1, compose_content: '', env_content: '' });
});

test('preflightSummary counts blocking problems, warnings and notes', () => {
  assert.equal(preflightSummary(null), '');
  assert.equal(preflightSummary({}), 'No problems found.');
  assert.equal(preflightSummary({ counts: { info: 2 } }), 'No problems found (2 notes).');
  assert.equal(preflightSummary({ counts: { info: 1 } }), 'No problems found (1 note).');
  assert.equal(preflightSummary({ counts: { block: 1, warn: 2, info: 1 } }), '1 blocking problem, 2 warnings, 1 note');
  assert.equal(preflightSummary({ counts: { warn: 1 } }), '1 warning');
});

test('planGroups lists only the non-empty groups and annotates recreated services', () => {
  assert.deepEqual(planGroups(null), []);
  assert.deepEqual(planGroups({}), []);
  const groups = planGroups({ recreated: [{ service: 'web', changes: ['image', 'env'] }, { service: 'db', changes: [] }, { service: 'cache' }], created: ['new'], removed: ['old'], unchanged: ['same'] });
  assert.deepEqual(groups.map((g) => g.key), ['recreated', 'created', 'removed', 'unchanged']);
  assert.deepEqual(groups[0].items, ['web (image; env)', 'db', 'cache']);
  assert.deepEqual(planGroups({ unchanged: ['x'] }).map((g) => g.label), ['Stays as it is']);
});

test('sourceLabel and markerLabel', () => {
  assert.deepEqual(['create', 'save', 'deploy', 'rollback', 'x', undefined].map(sourceLabel), ['Created', 'Saved', 'Deployed', 'Restored', 'Changed', 'Changed']);
  assert.equal(markerLabel(null, 'running'), '');
  assert.equal(markerLabel({ deployed: true }, 'running'), 'deployed');
  assert.equal(markerLabel({}, 'running'), '');
  assert.equal(markerLabel({ running: true }, 'running'), 'running');
  assert.equal(markerLabel({ running: true }, 'partial'), 'running');
  assert.equal(markerLabel({ running: true }, 'stopped'), 'last deployed');
});

test('diffRows flattens hunks into header and line rows', () => {
  assert.deepEqual(diffRows(null), []);
  assert.deepEqual(diffRows({ hunks: [{ old_start: 1, old_lines: 2, new_start: 1, new_lines: 3, lines: [{ op: 'add', new: 2, text: 'x' }, { op: 'del', old: 1, text: 'y' }, { op: 'ctx', text: 'z' }] }, { old_start: 9, old_lines: 1, new_start: 10, new_lines: 1 }] }), [
    { type: 'hunk', key: 'h-1-1', text: '@@ -1,2 +1,3 @@' },
    { type: 'add', key: 'l-1-1-0', old: '', new: 2, sign: '+', text: 'x' },
    { type: 'del', key: 'l-1-1-1', old: 1, new: '', sign: '-', text: 'y' },
    { type: 'ctx', key: 'l-1-1-2', old: '', new: '', sign: ' ', text: 'z' },
    { type: 'hunk', key: 'h-9-10', text: '@@ -9,1 +10,1 @@' },
  ]);
});

test('diffSummary captions identical, empty and changed diffs', () => {
  assert.equal(diffSummary(null), '');
  assert.equal(diffSummary({ identical: true }), 'No differences');
  assert.equal(diffSummary({}), 'No line differences');
  assert.equal(diffSummary({ note: 'Whitespace only' }), 'Whitespace only');
  assert.equal(diffSummary({ added: 3, removed: 1 }), '+3 -1 lines');
  assert.equal(diffSummary({ added: 1, removed: 0, approximate: true }), '+1 -0 lines (too large to align exactly; shown as a full replacement)');
});

test('rollbackNotice explains the restore and the optional deploy', () => {
  assert.equal(rollbackNotice(null), '');
  assert.equal(rollbackNotice({ unchanged: true }), 'The stack already had exactly this content.');
  assert.equal(rollbackNotice({ revision: { revision: 7 } }), 'Restored as revision #7.');
  assert.equal(rollbackNotice({}), 'Restored as revision #?.');
  const run = (status, message) => ({ revision: { revision: 2 }, deploy: { run: { status, message } } });
  assert.equal(rollbackNotice(run('succeeded'), true), 'Restored as revision #2. Deployed.');
  assert.equal(rollbackNotice(run('blocked', 'policy'), true), 'Restored as revision #2. The deploy was blocked: policy');
  assert.equal(rollbackNotice(run('denied', 'no rights'), true), 'Restored as revision #2. The deploy was not permitted: no rights');
  assert.equal(rollbackNotice(run('failed', 'timeout'), true), 'Restored as revision #2. The deploy failed: timeout');
  assert.equal(rollbackNotice(run('failed'), true), 'Restored as revision #2. The deploy failed.');
  assert.equal(rollbackNotice({ revision: { revision: 2 } }, true), 'Restored as revision #2. The deploy failed.');
  assert.equal(rollbackNotice(run('succeeded'), false), 'Restored as revision #2.');
});
