import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeFeatures, buildRoutes, buildNav, buildSlots, visibleNav, visibleSlots, isActive } from '../src/features/nav.js';

const inbox = { default: { order: 10, routes: [{ path: '/inbox', name: 'Inbox', component: () => null }], nav: [{ to: '/inbox', label: 'Inbox' }] } };
const audit = {
  default: {
    order: 50,
    routes: [{ path: '/reports', name: 'Reports', component: () => null, meta: { requiresAdmin: true, title: 'Reports' } }],
    nav: [{ to: '/reports', label: 'Reports', section: 'admin', visible: (u) => u?.is_admin }],
  },
};
const broken = { default: { nav: [{ to: '/x', label: 'X', visible: () => { throw new Error('boom'); } }] } };

test('features are sorted by order then id and tolerate missing fields', () => {
  const list = normalizeFeatures([['reports', audit], ['inbox', inbox], ['zeta', {}], ['alpha', {}]]);
  assert.deepEqual(list.map((f) => f.id), ['inbox', 'reports', 'alpha', 'zeta']);
  assert.deepEqual(list.find((f) => f.id === 'alpha').routes, []);
});

test('routes default to authenticated main-layout pages but keep feature overrides', () => {
  const routes = buildRoutes(normalizeFeatures([['inbox', inbox], ['reports', audit]]));
  assert.equal(routes.length, 2);
  assert.deepEqual(routes[0].meta, { requiresAuth: true, layout: 'main' });
  assert.deepEqual(routes[1].meta, { requiresAuth: true, layout: 'main', requiresAdmin: true, title: 'Reports' });
});

test('nav items inherit the feature order and land in the main section by default', () => {
  const nav = buildNav(normalizeFeatures([['reports', audit], ['inbox', inbox]]));
  assert.deepEqual(nav.map((n) => [n.label, n.section, n.order]), [['Inbox', 'main', 10], ['Reports', 'admin', 50]]);
  assert.ok(nav.every((n) => n.key));
});

test('visibleNav filters by section and by the item predicate, and never throws', () => {
  const nav = buildNav(normalizeFeatures([['inbox', inbox], ['reports', audit], ['broken', broken]]));
  assert.deepEqual(visibleNav(nav, 'main', { is_admin: true }, {}).map((n) => n.label), ['Inbox']);
  assert.deepEqual(visibleNav(nav, 'admin', { is_admin: true }, {}).map((n) => n.label), ['Reports']);
  assert.deepEqual(visibleNav(nav, 'admin', { is_admin: false }, {}), []);
  assert.deepEqual(visibleNav(nav, 'admin', null, {}), []);
});

test('isActive matches the page and its children but not look-alikes', () => {
  const item = { to: '/inbox' };
  assert.equal(isActive(item, '/inbox'), true);
  assert.equal(isActive(item, '/inbox/42'), true);
  assert.equal(isActive(item, '/inbox-archive'), false);
  assert.equal(isActive(item, '/dashboard'), false);
});

test('slots are collected per feature, ordered, and filtered by name and visibility', () => {
  const crash = { default: { order: 20, slots: [{ slot: 'container-detail', component: 'CrashCard' }] } };
  const editor = {
    default: {
      order: 10,
      slots: [
        { slot: 'container-detail-actions', component: 'EditButton' },
        { slot: 'container-detail', component: 'EditorNote', visible: (u) => u?.is_admin },
        { slot: 'container-detail', component: 'Broken', visible: () => { throw new Error('boom'); } },
      ],
    },
  };
  const slots = buildSlots(normalizeFeatures([['crash', crash], ['editor', editor], ['empty', {}]]));
  assert.equal(slots.length, 4);
  assert.deepEqual(
    visibleSlots(slots, 'container-detail', { is_admin: false }, {}).map((s) => s.component),
    ['CrashCard'],
  );
  assert.deepEqual(
    visibleSlots(slots, 'container-detail', { is_admin: true }, {}).map((s) => s.component),
    ['EditorNote', 'CrashCard'],
    'lower feature order renders first',
  );
  assert.deepEqual(visibleSlots(slots, 'container-detail-actions', null, {}).map((s) => s.component), ['EditButton']);
  assert.deepEqual(visibleSlots(slots, 'unknown-slot', null, {}), []);
});
