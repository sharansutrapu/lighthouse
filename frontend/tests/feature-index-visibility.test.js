import './helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { features } from '../src/features/registry.js';
import { sharedState } from '../src/utils/sharedState.js';

const users = {
  anonymous: null,
  plain: { id: 2, username: 'bob', is_admin: false },
  health: { id: 3, username: 'hana', is_admin: false, can_view_system_health: true },
  starter: { id: 4, username: 'sam', is_admin: false, can_start: true },
  deployer: { id: 5, username: 'dee', is_admin: false, can_create_deployments: true },
  admin: { id: 1, username: 'root', is_admin: true },
};
const signedIn = ['plain', 'health', 'starter', 'deployer', 'admin'];
const adminOnly = ['admin'];

const byId = (id) => features.find((f) => f.id === id);

// Who sees each sidebar entry that has a visible() predicate: `feature:path` -> user kinds.
const navVisibility = {
  'access:/admin/access': adminOnly,
  'agentops:/admin/agents': adminOnly,
  'agentops:/admin/ai': adminOnly,
  'alerting:/incidents': ['health', 'admin'],
  'audit:/admin/shell-sessions': adminOnly,
  'audit:/admin/access-review': adminOnly,
  'identity:/account': signedIn,
  'identity:/admin/identity': adminOnly,
  'metrics:/timeline': signedIn,
  'metrics:/checks': signedIn,
  'metrics:/capacity': ['health', 'admin'],
  'metrics:/health': ['health'],
  'onboarding:/doctor': adminOnly,
  'policy:/admin/policy': adminOnly,
  'posture:/posture': signedIn,
  'posture:/detections': signedIn,
  'reports:/reports': adminOnly,
  'reports:/oncall': signedIn,
  'reports:/msp': adminOnly,
  'safety:/recycle-bin': signedIn,
  'supply:/sbom': signedIn,
  'updates:/updates': signedIn,
};

// Same for slot components, keyed `feature#index of the slot entry`.
const slotVisibility = {
  'access#0': signedIn,
  'alerting#0': adminOnly,
  'alerting#1': adminOnly,
  'alerting#2': adminOnly,
  'alerting#3': adminOnly,
  'container-editor#0': adminOnly, // plus can_start accounts when the server allows it, see below
  'metrics#0': signedIn,
  'onboarding#1': adminOnly,
  'policy#0': ['starter', 'deployer', 'admin'],
  'policy#1': ['starter', 'deployer', 'admin'],
  'posture#0': signedIn,
  'safety#0': ['deployer', 'admin'],
  'safety#1': ['starter', 'deployer', 'admin'],
};

const withPredicate = (list) => list.filter((entry) => typeof entry.visible === 'function');

test('every nav predicate is covered by the expectations table (a new one must be added here)', () => {
  const found = features.flatMap((f) => withPredicate(f.nav).map((n) => `${f.id}:${n.to}`)).sort();
  assert.deepEqual(found, Object.keys(navVisibility).sort());
  const slots = features.flatMap((f) => f.slots.map((s, i) => [`${f.id}#${i}`, s]).filter(([, s]) => typeof s.visible === 'function').map(([key]) => key)).sort();
  assert.deepEqual(slots, Object.keys(slotVisibility).sort());
});

for (const [key, allowed] of Object.entries(navVisibility)) {
  test(`nav ${key} is visible to: ${allowed.join(', ')}`, () => {
    const [id, to] = [key.slice(0, key.indexOf(':')), key.slice(key.indexOf(':') + 1)];
    const item = byId(id).nav.find((n) => n.to === to);
    for (const [kind, user] of Object.entries(users)) {
      assert.equal(Boolean(item.visible(user)), allowed.includes(kind), `${kind} on ${key}`);
    }
  });
}

for (const [key, allowed] of Object.entries(slotVisibility)) {
  test(`slot ${key} is visible to: ${allowed.join(', ')}`, () => {
    const [id, index] = key.split('#');
    const slot = byId(id).slots[Number(index)];
    for (const [kind, user] of Object.entries(users)) {
      assert.equal(Boolean(slot.visible(user)), allowed.includes(kind), `${kind} on ${key}`);
    }
  });
}

test('the editor actions also show for accounts that may start containers while the server allows it', () => {
  const slot = byId('container-editor').slots[0];
  const saved = sharedState.envStartPermission;
  try {
    sharedState.envStartPermission = false;
    assert.equal(Boolean(slot.visible(users.starter)), false);
    sharedState.envStartPermission = true;
    assert.equal(Boolean(slot.visible(users.starter)), true);
    assert.equal(Boolean(slot.visible(users.plain)), false, 'the account flag is needed as well');
    assert.equal(Boolean(slot.visible(users.anonymous)), false);
  } finally {
    sharedState.envStartPermission = saved;
  }
});

test('predicates tolerate missing users', () => {
  for (const f of features) {
    for (const entry of [...withPredicate(f.nav), ...withPredicate(f.slots)]) {
      for (const user of [undefined, null]) {
        assert.equal(Boolean(entry.visible(user)), false, `${f.id} ${entry.to ?? entry.slot} for ${JSON.stringify(user)}`);
      }
    }
  }
});

test('admin-only routes are not offered in the sidebar to anyone but administrators', () => {
  for (const f of features) {
    for (const route of f.routes.filter((r) => r.meta?.requiresAdmin)) {
      const item = f.nav.find((n) => n.to === route.path);
      if (item?.visible) {
        for (const kind of Object.keys(users).filter((k) => k !== 'admin')) {
          assert.equal(Boolean(item.visible(users[kind])), false, `${f.id} ${route.path} for ${kind}`);
        }
      }
    }
  }
});

// Route loaders resolve to the module, defineAsyncComponent's __asyncLoader to the component itself.
const isComponent = (loaded) => {
  const component = loaded?.default ?? loaded;
  return !!component && typeof component === 'object' && ('render' in component || 'setup' in component);
};

test('every lazy route component and async slot component loads as a Vue component', async () => {
  let loaded = 0;
  for (const f of features) {
    for (const route of f.routes) {
      if (typeof route.component !== 'function') continue;
      assert.ok(isComponent(await route.component()), `${f.id} ${route.path}`);
      loaded += 1;
    }
    for (const slot of f.slots) {
      if (typeof slot.component?.__asyncLoader !== 'function') continue;
      assert.ok(isComponent(await slot.component.__asyncLoader()), `${f.id} slot ${slot.slot}`);
      loaded += 1;
    }
  }
  assert.ok(loaded >= 25, `expected to load many components, loaded ${loaded}`);
});
