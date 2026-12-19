import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { harness, signIn, ADMIN, VIEWER, EDITOR, registerRegistryShim } from './_helpers.js';
import { visibleNav, visibleSlots, normalizeFeatures, buildNav, buildRoutes, buildSlots } from '../../../src/features/nav.js';

registerRegistryShim();
const { features, featureRoutes, featureNav, featureSlots } = await import('../../../src/features/registry.js');

const h = harness();
afterEach(() => h.done());

const OURS = ['posture', 'safety', 'supply', 'updates', 'agentops', 'catalog', 'metrics', 'onboarding', 'operations', 'reports', 'topology', 'ux'];
const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const routerSource = readFileSync(path.join(frontendRoot, 'src/router/index.js'), 'utf8');
const ours = (id) => features.find((f) => f.id === id);

const NO_PERMS = { id: 9, username: 'nobody', is_admin: false };
const HEALTH = { id: 10, username: 'health', is_admin: false, can_view_system_health: true };
const itemsFor = (id, user, section) => visibleNav(featureNav.filter((n) => n.featureId === id), section, user, {}).map((n) => n.to).sort();

test('every feature of this slice is discovered by the registry (fleet has no index and is not a feature)', () => {
  for (const id of OURS) assert.ok(ours(id), `${id} is registered`);
  assert.equal(ours('fleet'), undefined);
  assert.deepEqual(features.map((f) => f.id), [...features].sort((a, b) => a.order - b.order || a.id.localeCompare(b.id)).map((f) => f.id), 'features are sorted by order then id');
});

test('route entries resolve to real components, are authenticated and unique across all features', async () => {
  const seenPaths = new Map();
  const seenNames = new Map();
  for (const route of featureRoutes) {
    assert.equal(seenPaths.has(route.path), false, `duplicate route path ${route.path} (${seenPaths.get(route.path)})`);
    seenPaths.set(route.path, route.name);
    assert.equal(seenNames.has(route.name), false, `duplicate route name ${route.name}`);
    seenNames.set(route.name, route.path);
  }
  for (const id of OURS) {
    for (const route of ours(id).routes) {
      assert.ok(route.path.startsWith('/'), `${id}: ${route.path}`);
      assert.ok(route.name, `${id}: ${route.path} has a name`);
      assert.ok(route.meta?.title, `${id}: ${route.path} has a title`);
      const built = featureRoutes.find((r) => r.path === route.path);
      assert.equal(built.meta.requiresAuth, true);
      assert.equal(built.meta.layout, 'main');
      let component = route.component;
      if (typeof component === 'function' && !component.setup && !component.render) component = (await component()).default;
      assert.ok(component && (component.setup || component.render || component.template), `${id}: ${route.path} resolves to a component`);
    }
  }
});

test('admin-only routes are matched by admin-only nav items and nav links point at existing routes', () => {
  const corePaths = ['/health'];
  for (const id of OURS) {
    const feature = ours(id);
    const routePaths = new Set(feature.routes.map((r) => r.path));
    for (const item of feature.nav) {
      const known = routePaths.has(item.to) || featureRoutes.some((r) => r.path === item.to) || corePaths.includes(item.to);
      assert.ok(known, `${id}: nav ${item.to} has a route`);
      if (corePaths.includes(item.to)) assert.ok(routerSource.includes(`path: '${item.to}'`), `${item.to} is a route of the core router`);
      const route = feature.routes.find((r) => r.path === item.to);
      if (route?.meta?.requiresAdmin) {
        assert.equal(!!item.visible?.(NO_PERMS, {}), false, `${id}: ${item.to} is hidden from non-admins`);
        assert.equal(!!item.visible?.(ADMIN, {}), true, `${id}: ${item.to} is visible to admins`);
      }
    }
  }
});

test('nav visibility per role: posture, safety, supply, updates, catalog, topology, operations, ux', () => {
  for (const id of ['posture', 'safety', 'supply', 'updates']) {
    assert.ok(itemsFor(id, VIEWER, 'main').length >= 1, `${id}: visible to any signed-in user`);
    assert.deepEqual(itemsFor(id, null, 'main'), [], `${id}: hidden when signed out`);
  }
  assert.deepEqual(itemsFor('posture', VIEWER, 'main'), ['/detections', '/posture']);
  assert.deepEqual(itemsFor('safety', NO_PERMS, 'main'), ['/recycle-bin']);
  assert.deepEqual(itemsFor('supply', NO_PERMS, 'main'), ['/sbom']);
  assert.deepEqual(itemsFor('updates', NO_PERMS, 'main'), ['/updates']);
  assert.deepEqual(itemsFor('catalog', NO_PERMS, 'main'), ['/catalog']);
  assert.deepEqual(itemsFor('topology', NO_PERMS, 'main'), ['/diagnostics', '/topology']);
  assert.deepEqual(itemsFor('operations', NO_PERMS, 'main'), ['/operations']);
  assert.deepEqual(itemsFor('ux', ADMIN, 'main'), []);
  assert.deepEqual(itemsFor('ux', ADMIN, 'admin'), []);
});

test('nav visibility per role: agentops, onboarding, reports, metrics', () => {
  assert.deepEqual(itemsFor('agentops', ADMIN, 'admin'), ['/admin/agents', '/admin/ai']);
  assert.deepEqual(itemsFor('agentops', VIEWER, 'admin'), []);
  assert.deepEqual(itemsFor('agentops', null, 'admin'), []);
  assert.deepEqual(itemsFor('onboarding', ADMIN, 'admin'), ['/doctor']);
  assert.deepEqual(itemsFor('onboarding', VIEWER, 'admin'), []);
  assert.deepEqual(itemsFor('reports', ADMIN, 'main'), ['/oncall', '/reports']);
  assert.deepEqual(itemsFor('reports', ADMIN, 'admin'), ['/msp']);
  assert.deepEqual(itemsFor('reports', VIEWER, 'main'), ['/oncall'], 'on-call is readable by everyone signed in');
  assert.deepEqual(itemsFor('reports', VIEWER, 'admin'), []);
  assert.deepEqual(itemsFor('reports', null, 'main'), []);

  assert.deepEqual(itemsFor('metrics', ADMIN, 'main').sort(), ['/capacity', '/checks', '/timeline']);
  assert.deepEqual(itemsFor('metrics', VIEWER, 'main').sort(), ['/checks', '/timeline']);
  assert.deepEqual(itemsFor('metrics', HEALTH, 'main').sort(), ['/capacity', '/checks', '/health', '/timeline'], 'system health accounts get Capacity and System Health');
  assert.deepEqual(itemsFor('metrics', null, 'main'), []);
});

test('the System Health nav item is not duplicated for admins', () => {
  assert.equal(itemsFor('metrics', ADMIN, 'main').includes('/health'), false);
});

test('nav items are well formed and keys are unique', () => {
  const keys = new Set();
  for (const item of featureNav) {
    assert.ok(item.label && item.to, `${item.featureId}: label and to`);
    assert.ok(item.elements || item.icon, `${item.featureId}:${item.to} has an icon`);
    assert.equal(keys.has(item.key), false);
    keys.add(item.key);
    assert.ok(['main', 'admin'].includes(item.section), `${item.featureId}:${item.to} section ${item.section}`);
  }
});

const SLOT_CONTEXT_KEYS = {
  'container-detail': 'container',
  'container-detail-actions': 'container',
  'stack-detail': 'stack',
  'stack-run-error': 'explanation',
  'operation-result': 'explanation',
  'alert-history-detail': 'entry',
  'container-create-policy': 'form',
  'dashboard-top': null,
};

async function realComponent(component) {
  if (component.__asyncLoader) {
    const loaded = await component.__asyncLoader();
    return loaded.default ?? loaded;
  }
  return component;
}

test('slot contract: every slot component of this slice declares the prop the slot context provides', async () => {
  const mine = featureSlots.filter((s) => OURS.includes(s.featureId));
  assert.ok(mine.length >= 8);
  for (const entry of mine) {
    assert.ok(entry.slot in SLOT_CONTEXT_KEYS, `${entry.key}: unknown slot ${entry.slot}`);
    const key = SLOT_CONTEXT_KEYS[entry.slot];
    const component = await realComponent(entry.component);
    const props = Array.isArray(component.props) ? component.props : Object.keys(component.props || {});
    if (key) assert.ok(props.includes(key), `${entry.key}: <${component.__name || 'component'}> must accept "${key}", has [${props}]`);
    else assert.deepEqual(props, [], `${entry.key}: dashboard-top passes no props`);
    for (const wrong of ['stackId', 'containerId', 'containerName']) assert.equal(props.includes(wrong), false, `${entry.key}: old-style prop ${wrong}`);
  }
});

test('slot visibility predicates per role', () => {
  const names = (slot, user) => visibleSlots(featureSlots.filter((s) => OURS.includes(s.featureId)), slot, user, {}).map((s) => s.featureId);
  assert.deepEqual(names('stack-detail', ADMIN).sort(), ['catalog', 'safety', 'safety']);
  assert.deepEqual(names('stack-detail', EDITOR).sort(), ['catalog', 'safety', 'safety']);
  assert.deepEqual(names('stack-detail', VIEWER), ['catalog'], 'a user with no stack permission only gets the catalog actions (server enforces)');
  assert.deepEqual(names('stack-detail', { id: 3, can_start: true }).sort(), ['catalog', 'safety'], 'start/stop rights show history but not the check');
  assert.deepEqual(names('dashboard-top', ADMIN).sort(), ['onboarding', 'onboarding']);
  assert.deepEqual(names('dashboard-top', VIEWER), ['onboarding'], 'the setup card is admin-only');
  assert.deepEqual(names('container-detail', VIEWER).sort(), ['metrics', 'posture', 'topology']);
  assert.deepEqual(names('container-detail', null), ['topology'], 'only slots without a predicate render signed out');
  assert.deepEqual(names('stack-run-error', VIEWER), ['safety']);
  assert.deepEqual(names('operation-result', VIEWER), ['safety']);
});

test('slot entries are sorted by feature order and a throwing predicate hides the entry', () => {
  const list = buildSlots(normalizeFeatures([
    ['b', { order: 20, slots: [{ slot: 's', component: {}, visible: () => { throw new Error('boom'); } }, { slot: 's', component: {} }] }],
    ['a', { order: 10, slots: [{ slot: 's', component: {} }] }],
  ]));
  assert.deepEqual(visibleSlots(list, 's', ADMIN, {}).map((s) => s.featureId), ['a', 'b']);
  assert.equal(buildNav(normalizeFeatures([['x', { nav: [{ to: '/x', label: 'X' }] }]]))[0].key, 'x:/x:0');
  assert.equal(buildRoutes(normalizeFeatures([['x', { routes: [{ path: '/x', meta: { requiresAuth: false } }] }]]))[0].meta.requiresAuth, false);
});

test('route files referenced outside the feature folder exist (metrics views and slot component)', () => {
  for (const rel of ['src/views/MetricsTimelineView.vue', 'src/views/MetricsChecksView.vue', 'src/views/MetricsCapacityView.vue', 'src/components/ContainerMetricsCards.vue']) {
    assert.ok(existsSync(path.join(frontendRoot, rel)), rel);
  }
  assert.ok(ours('metrics').routes.every((r) => typeof r.component === 'function'));
});
