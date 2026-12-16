import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeFeatures, buildRoutes, buildNav, buildSlots, visibleNav, visibleSlots } from '../src/features/nav.js';
import access from '../src/features/access/index.js';

const features = normalizeFeatures([['access', { default: access }]]);

test('the access feature adds Projects for everyone and Access for administrators', () => {
  const nav = buildNav(features);
  const admin = { is_admin: true };
  const member = { is_admin: false };

  assert.deepEqual(visibleNav(nav, 'main', member, {}).map((n) => n.to), ['/projects']);
  assert.deepEqual(visibleNav(nav, 'main', admin, {}).map((n) => n.to), ['/projects']);
  assert.deepEqual(visibleNav(nav, 'admin', admin, {}).map((n) => n.to), ['/admin/access']);
  assert.deepEqual(visibleNav(nav, 'admin', member, {}), []);
  assert.deepEqual(visibleNav(nav, 'admin', null, {}), []);
});

test('the access page is an admin-only route and Projects is open to every signed-in user', () => {
  const routes = buildRoutes(features);
  const byPath = Object.fromEntries(routes.map((r) => [r.path, r]));

  assert.equal(byPath['/projects'].meta.requiresAuth, true);
  assert.equal(byPath['/projects'].meta.requiresAdmin, undefined);
  assert.equal(byPath['/admin/access'].meta.requiresAdmin, true);
  assert.equal(byPath['/admin/access'].meta.requiresAuth, true);
  for (const route of routes) assert.equal(typeof route.component, 'function', `${route.path} loads lazily`);
});

test('route names are what the page header shows', () => {
  const names = Object.fromEntries(buildRoutes(features).map((r) => [r.path, r.name]));
  assert.deepEqual(names, { '/projects': 'Projects', '/admin/access': 'Access' });
});

test('the Ownership card is offered on the container page to signed-in users only', () => {
  const slots = buildSlots(features);
  assert.equal(visibleSlots(slots, 'container-detail', { is_admin: false }, {}).length, 1);
  assert.equal(visibleSlots(slots, 'container-detail', { is_admin: true }, {}).length, 1);
  assert.equal(visibleSlots(slots, 'container-detail', null, {}).length, 0);
  assert.equal(visibleSlots(slots, 'dashboard-top', { is_admin: true }, {}).length, 0);
});
