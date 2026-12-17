import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeFeatures, buildRoutes, buildNav, visibleNav } from '../src/features/nav.js';
import audit from '../src/features/audit/index.js';

const features = normalizeFeatures([['audit', { default: audit }]]);

test('audit feature registers admin-only Shell Sessions and Access Review routes', () => {
  const routes = buildRoutes(features);
  const byPath = Object.fromEntries(routes.map((r) => [r.path, r]));

  assert.ok(byPath['/admin/shell-sessions']);
  assert.ok(byPath['/admin/access-review']);
  assert.equal(byPath['/admin/shell-sessions'].meta.requiresAuth, true);
  assert.equal(byPath['/admin/shell-sessions'].meta.requiresAdmin, true);
  assert.equal(byPath['/admin/access-review'].meta.requiresAuth, true);
  assert.equal(byPath['/admin/access-review'].meta.requiresAdmin, true);
  for (const r of routes) {
    assert.equal(typeof r.component, 'function');
  }
});

test('audit feature nav items appear in admin section for admins only', () => {
  const nav = buildNav(features);
  const admin = { is_admin: true };
  const member = { is_admin: false };

  assert.deepEqual(
    visibleNav(nav, 'admin', admin, {}).map((n) => n.to),
    ['/admin/access-review', '/admin/shell-sessions'],
  );
  assert.deepEqual(visibleNav(nav, 'admin', member, {}), []);
  assert.deepEqual(visibleNav(nav, 'admin', null, {}), []);
  assert.deepEqual(visibleNav(nav, 'main', admin, {}), []);
});
