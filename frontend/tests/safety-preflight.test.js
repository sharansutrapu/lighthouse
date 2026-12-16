import test from 'node:test';
import assert from 'node:assert/strict';
import { canCheckStacks, preflightRequest, preflightSummary, planGroups } from '../src/features/safety/stacks.js';
import { normalizeFeatures, buildSlots, visibleSlots } from '../src/features/nav.js';
import safety from '../src/features/safety/index.js';

test('who is offered the check mirrors the server', () => {
  assert.equal(canCheckStacks(null), false);
  assert.equal(canCheckStacks({ can_start: true }), false);
  assert.equal(canCheckStacks({ can_delete_deployments: true }), false);
  for (const flag of ['is_admin', 'can_create_deployments', 'can_edit_deployments']) {
    assert.equal(canCheckStacks({ [flag]: true }), true, flag);
  }
});

test('editors send the editor text, everybody else only names the stack', () => {
  const stack = { id: 7, name: 'shop', compose_content: 'services: {}', env_content: 'A=1' };
  assert.deepEqual(preflightRequest(stack, { can_edit_deployments: true }), {
    stack_id: 7, compose_content: 'services: {}', env_content: 'A=1',
  });
  assert.deepEqual(preflightRequest(stack, { is_admin: true }), { stack_id: 7, compose_content: 'services: {}', env_content: 'A=1' });
  assert.deepEqual(preflightRequest(stack, { can_create_deployments: true }), { stack_id: 7 });
  assert.deepEqual(preflightRequest({ id: 7 }, { is_admin: true }), { stack_id: 7, compose_content: '', env_content: '' });
  assert.equal(preflightRequest(null, { is_admin: true }), null);
  assert.equal(preflightRequest({ name: 'unsaved' }, { is_admin: true }), null);
});

test('the verdict counts what matters first', () => {
  assert.equal(preflightSummary(null), '');
  assert.equal(preflightSummary({ counts: {} }), 'No problems found.');
  assert.equal(preflightSummary({ counts: { info: 2 } }), 'No problems found (2 notes).');
  assert.equal(preflightSummary({ counts: { block: 1, warn: 2, info: 3 } }), '1 blocking problem, 2 warnings, 3 notes');
  assert.equal(preflightSummary({ counts: { warn: 1 } }), '1 warning');
});

test('the recreate preview shows only what there is', () => {
  assert.deepEqual(planGroups(null), []);
  assert.deepEqual(planGroups({ recreated: [], created: [], removed: [], unchanged: [] }), []);
  const groups = planGroups({
    recreated: [{ service: 'web', changes: ['image', 'environment: LOG_LEVEL'] }, { service: 'job', changes: [] }],
    created: ['cache'],
    removed: [],
    unchanged: ['db'],
  });
  assert.deepEqual(groups.map((g) => g.key), ['recreated', 'created', 'unchanged']);
  assert.deepEqual(groups[0].items, ['web (image; environment: LOG_LEVEL)', 'job']);
  assert.deepEqual(planGroups({ created: ['a'] }).map((g) => g.key), ['created'], 'missing lists are tolerated');
});

test('the check panel comes before the history panel and only for people who can deploy or edit', () => {
  const entries = buildSlots(normalizeFeatures([['safety', safety]]));
  const panels = (user) => visibleSlots(entries, 'stack-detail', user, {});
  assert.equal(panels({ can_create_deployments: true }).length, 2);
  assert.equal(panels({ can_start: true }).length, 1, 'starters see the history but cannot ask for a check');
  assert.equal(panels(null).length, 0);
  const both = panels({ is_admin: true });
  assert.ok(both[0].key < both[1].key, 'the check is listed first');
});
