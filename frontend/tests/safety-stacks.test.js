import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canViewStacks,
  canEditStacks,
  canDeployStacks,
  canReadStackSecrets,
  sourceLabel,
  markerLabel,
  diffRows,
  diffSummary,
  rollbackNotice,
} from '../src/features/safety/stacks.js';
import { normalizeFeatures, buildSlots, visibleSlots } from '../src/features/nav.js';
import safety from '../src/features/safety/index.js';

test('stack permission helpers mirror the backend rules', () => {
  assert.equal(canViewStacks(null), false);
  assert.equal(canViewStacks({}), false);
  assert.equal(canViewStacks({ can_view_system_health: true }), false);
  for (const flag of ['is_admin', 'can_create_deployments', 'can_edit_deployments', 'can_delete_deployments', 'can_start', 'can_stop', 'can_restart']) {
    assert.equal(canViewStacks({ [flag]: true }), true, flag);
  }
  assert.equal(canEditStacks({ can_create_deployments: true }), false);
  assert.equal(canEditStacks({ can_edit_deployments: true }), true);
  assert.equal(canDeployStacks({ can_edit_deployments: true }), false);
  assert.equal(canDeployStacks({ can_create_deployments: true }), true);
  assert.equal(canReadStackSecrets({ can_edit_deployments: true }), true);
  assert.equal(canReadStackSecrets({ can_create_deployments: true }), false);
  assert.equal(canReadStackSecrets({ is_admin: true }), true);
});

test('revision labels', () => {
  assert.equal(sourceLabel('create'), 'Created');
  assert.equal(sourceLabel('rollback'), 'Restored');
  assert.equal(sourceLabel('something-new'), 'Changed');

  assert.equal(markerLabel({ running: true, deployed: true }, 'running'), 'running');
  assert.equal(markerLabel({ running: true, deployed: true }, 'partial'), 'running');
  assert.equal(markerLabel({ running: true, deployed: true }, 'stopped'), 'last deployed');
  assert.equal(markerLabel({ running: false, deployed: true }, 'running'), 'deployed');
  assert.equal(markerLabel({ running: false, deployed: false }, 'running'), '');
  assert.equal(markerLabel(null, 'running'), '');
});

test('diffRows flattens hunks into header and line rows', () => {
  const diff = {
    hunks: [
      {
        old_start: 2, old_lines: 3, new_start: 2, new_lines: 3,
        lines: [
          { op: 'equal', text: 'services:', old: 2, new: 2 },
          { op: 'del', text: '  image: a', old: 3 },
          { op: 'add', text: '  image: b', new: 3 },
        ],
      },
      { old_start: 20, old_lines: 1, new_start: 20, new_lines: 2, lines: [{ op: 'add', text: 'x', new: 21 }] },
    ],
  };
  const rows = diffRows(diff);
  assert.deepEqual(rows.map((r) => r.type), ['hunk', 'equal', 'del', 'add', 'hunk', 'add']);
  assert.equal(rows[0].text, '@@ -2,3 +2,3 @@');
  assert.deepEqual(rows.slice(1, 4).map((r) => r.sign), [' ', '-', '+']);
  assert.deepEqual([rows[2].old, rows[2].new, rows[3].old, rows[3].new], [3, '', '', 3]);
  assert.equal(new Set(rows.map((r) => r.key)).size, rows.length, 'row keys are unique');
  assert.deepEqual(diffRows(null), []);
  assert.deepEqual(diffRows({ hunks: [] }), []);
});

test('diffSummary', () => {
  assert.equal(diffSummary(null), '');
  assert.equal(diffSummary({ identical: true }), 'No differences');
  assert.equal(diffSummary({ added: 3, removed: 1 }), '+3 -1 lines');
  assert.equal(diffSummary({ added: 0, removed: 0, note: 'Only line endings differ.' }), 'Only line endings differ.');
  assert.match(diffSummary({ added: 500, removed: 500, approximate: true }), /too large to align/);
});

test('rollbackNotice says what happened, including the deploy', () => {
  assert.equal(rollbackNotice(null, false), '');
  assert.equal(rollbackNotice({ unchanged: true }, false), 'The stack already had exactly this content.');
  assert.equal(rollbackNotice({ revision: { revision: 7 } }, false), 'Restored as revision #7.');
  assert.equal(rollbackNotice({ revision: { revision: 7 }, deploy: { run: { status: 'succeeded' } } }, true), 'Restored as revision #7. Deployed.');
  assert.match(rollbackNotice({ revision: { revision: 7 }, deploy: { run: { status: 'blocked', message: 'port 80 is taken' } } }, true), /blocked: port 80 is taken/);
  assert.match(rollbackNotice({ revision: { revision: 7 }, deploy: { run: { status: 'failed', message: 'boom' } } }, true), /deploy failed: boom/);
  assert.match(rollbackNotice({ revision: { revision: 7 }, deploy: { run: { status: 'denied', message: 'no' } } }, true), /not permitted: no/);
});

test('the safety feature adds a stack-detail panel only for people who can see stacks', () => {
  const entries = buildSlots(normalizeFeatures([['safety', safety]]));
  const panels = (user) => visibleSlots(entries, 'stack-detail', user, {});
  assert.equal(panels({ can_create_deployments: true }).length >= 1, true);
  assert.equal(panels({ can_start: true }).length >= 1, true);
  assert.equal(panels({ can_view_system_health: true }).length, 0);
  assert.equal(panels(null).length, 0);
  assert.ok(entries.every((e) => e.component), 'every slot entry has a component');
});

test('error explanations are offered wherever a failed stack action or operation is shown', () => {
  const entries = buildSlots(normalizeFeatures([['safety', safety]]));
  for (const slot of ['stack-run-error', 'operation-result']) {
    for (const user of [null, { can_view_system_health: true }, { is_admin: true }]) {
      assert.equal(visibleSlots(entries, slot, user, {}).length, 1, `${slot} for ${JSON.stringify(user)}`);
    }
  }
});
