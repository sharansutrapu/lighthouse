import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeFeatures, buildRoutes, buildNav, buildSlots, visibleNav, visibleSlots } from '../src/features/nav.js';
import alerting from '../src/features/alerting/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const featureDir = join(here, '..', 'src', 'features', 'alerting');
const features = normalizeFeatures([['alerting', { default: alerting }]]);
const admin = { is_admin: true };
const healthViewer = { is_admin: false, can_view_system_health: true };
const plainUser = { is_admin: false, can_view_system_health: false };

test('the incidents page is one authenticated route in the main layout', () => {
  const [route] = buildRoutes(features);
  assert.equal(route.path, '/incidents');
  assert.equal(route.name, 'Incidents');
  assert.deepEqual(route.meta, { requiresAuth: true, layout: 'main', title: 'Alert Incidents' });
  assert.equal(typeof route.component, 'function', 'the page is loaded lazily');
});

test('incidents show up in the sidebar for admins and System Health viewers only', () => {
  const nav = buildNav(features);
  assert.equal(nav.length, 1);
  assert.equal(nav[0].to, '/incidents');
  assert.ok(nav[0].elements.length > 0, 'it brings its own icon');
  assert.deepEqual(visibleNav(nav, 'main', admin, {}).map((n) => n.label), ['Incidents']);
  assert.deepEqual(visibleNav(nav, 'main', healthViewer, {}).map((n) => n.label), ['Incidents']);
  assert.deepEqual(visibleNav(nav, 'main', plainUser, {}), []);
  assert.deepEqual(visibleNav(nav, 'main', null, {}), []);
});

test('the alert manager gets incidents, silences and channels as tabs, for admins only', () => {
  const slots = buildSlots(features);
  const tabs = visibleSlots(slots, 'alerts-tab', admin, {});
  assert.deepEqual(tabs.map((s) => s.tab.id), ['incidents', 'silences', 'channels']);
  assert.deepEqual(tabs.map((s) => s.tab.label), ['Incidents', 'Silences', 'Channels']);
  assert.ok(tabs.every((s) => s.component), 'every tab has a component');
  assert.deepEqual(visibleSlots(slots, 'alerts-tab', healthViewer, {}), []);
  assert.deepEqual(visibleSlots(slots, 'alerts-tab', null, {}), []);
});

test('the alert details dialog gets the delivery panel, for admins only', () => {
  const slots = buildSlots(features);
  assert.equal(visibleSlots(slots, 'alert-history-detail', admin, {}).length, 1);
  assert.equal(visibleSlots(slots, 'alert-history-detail', plainUser, {}).length, 0);
});

test('every component the feature points at exists', () => {
  const source = readFileSync(join(featureDir, 'index.js'), 'utf8');
  const targets = [...source.matchAll(/import\('\.\/([^']+)'\)/g)].map((m) => m[1]);
  assert.deepEqual(
    targets.sort(),
    ['ChannelsPanel.vue', 'HistoryExtras.vue', 'IncidentsPanel.vue', 'IncidentsView.vue', 'SilencesPanel.vue'],
  );
  for (const file of targets) assert.ok(existsSync(join(featureDir, file)), file);
});

test('the Control Center opens the rule editor from its hero button', () => {
  const admin = readFileSync(join(here, '..', 'src', 'views', 'Admin.vue'), 'utf8');
  assert.doesNotMatch(admin, /openNewAlertModal/, 'the old handler was never defined');
  assert.match(admin, /@click="alertsManagerRef\?\.openCreateModal\(\)"/);
  const manager = readFileSync(join(here, '..', 'src', 'components', 'AlertsManager.vue'), 'utf8');
  assert.match(manager, /defineExpose\(\{ openCreateModal \}\)/);
});
