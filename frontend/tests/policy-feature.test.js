import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeFeatures, buildRoutes, buildNav, buildSlots, visibleNav, visibleSlots } from '../src/features/nav.js';
import policy from '../src/features/policy/index.js';
import safety from '../src/features/safety/index.js';

const features = normalizeFeatures([
  ['policy', { default: policy }],
  ['safety', { default: safety }],
]);

test('policy feature registers Approvals nav for everyone and Policy nav for admins only', () => {
  const nav = buildNav(features);
  const admin = { is_admin: true };
  const member = { is_admin: false };

  assert.equal(visibleNav(nav, 'main', member, {}).some((n) => n.to === '/approvals'), true);
  assert.equal(visibleNav(nav, 'main', admin, {}).some((n) => n.to === '/approvals'), true);
  assert.equal(visibleNav(nav, 'admin', admin, {}).some((n) => n.to === '/admin/policy'), true);
  assert.equal(visibleNav(nav, 'admin', member, {}).some((n) => n.to === '/admin/policy'), false);
});

test('policy feature routes have expected auth/admin meta and lazy components', () => {
  const routes = buildRoutes(features);
  const byPath = Object.fromEntries(routes.map((r) => [r.path, r]));

  assert.equal(byPath['/approvals'].meta.requiresAuth, true);
  assert.equal(byPath['/approvals'].meta.requiresAdmin, undefined);
  assert.equal(byPath['/admin/policy'].meta.requiresAuth, true);
  assert.equal(byPath['/admin/policy'].meta.requiresAdmin, true);
  assert.equal(typeof byPath['/approvals'].component, 'function');
  assert.equal(typeof byPath['/admin/policy'].component, 'function');
});

test('policy slots coexist with safety stack-detail slot and appear on container-create-policy', () => {
  const slots = buildSlots(features);
  const deployer = { can_create_deployments: true };
  const observer = { can_view_system_health: true };

  // Both safety (StackCheck + StackHistory) and policy (PolicyStackCheck) render in stack-detail.
  const stackPanels = visibleSlots(slots, 'stack-detail', deployer, {});
  assert.equal(stackPanels.some((s) => s.featureId === 'safety'), true);
  assert.equal(stackPanels.some((s) => s.featureId === 'policy'), true);

  assert.equal(visibleSlots(slots, 'container-create-policy', deployer, {}).length, 1);
  assert.equal(visibleSlots(slots, 'container-create-policy', observer, {}).length, 0);
});
