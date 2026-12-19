// Pure helpers behind the feature registry. They have no Vite-specific imports
// so they can be unit-tested with `node --test`.

const DEFAULT_ORDER = 100;

// normalizeFeatures turns raw feature modules into a sorted list. A feature is
// the default export of src/features/<id>/index.js:
//
//   export default {
//     order: 20,                       // optional, lower sorts first
//     routes: [{ path, name, component, meta? }],
//     nav:    [{ to, label, icon?, elements?, section?, order?, visible?, badge? }],
//   }
export function normalizeFeatures(entries) {
  return entries
    .map(([id, mod]) => ({ id, order: DEFAULT_ORDER, routes: [], nav: [], slots: [], ...(mod?.default ?? mod ?? {}) }))
    .sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));
}

// buildRoutes adds the defaults every feature page needs (authenticated, inside
// the main layout) and lets a feature override them through route.meta.
export function buildRoutes(features) {
  return features.flatMap((f) =>
    f.routes.map((r) => ({
      ...r,
      meta: { requiresAuth: true, layout: 'main', ...(r.meta || {}) },
    })),
  );
}

// buildNav flattens every feature's nav items, keeping the feature's order as
// the default sort key and a stable tiebreak on the label.
export function buildNav(features) {
  return features
    .flatMap((f) =>
      f.nav.map((n, index) => ({
        section: 'main',
        order: f.order,
        ...n,
        featureId: f.id,
        key: `${f.id}:${n.to}:${index}`,
      })),
    )
    .sort((a, b) => a.order - b.order || a.label.localeCompare(b.label));
}

// visibleNav returns the items for one sidebar section that the current user
// may see. `visible(user, state)` is the item's own predicate; admin-only items
// are simply `visible: (u) => u?.is_admin`.
export function visibleNav(items, section, user, state) {
  return items.filter((item) => {
    if (item.section !== section) return false;
    if (typeof item.visible !== 'function') return true;
    try {
      return !!item.visible(user, state);
    } catch {
      return false;
    }
  });
}

// isActive decides whether a nav item is the current page (or a child of it).
export function isActive(item, path) {
  return path === item.to || path.startsWith(`${item.to}/`);
}

// buildSlots flattens the components features contribute to named slots in
// existing pages. A feature declares them as
//   slots: [{ slot: 'container-detail', component, order?, visible? }]
// where `component` is a Vue component (use defineAsyncComponent for lazy
// loading). Pages render them with <FeatureSlot name="..." :context="{...}" />.
//
// Slots currently available:
//   dashboard-top              top of the Dashboard, under the hero
//   container-detail-actions   the action chips on a container's page   ({ container })
//   container-detail           a panel section on a container's page    ({ container })
//   stack-detail               under the Stack Studio editor            ({ stack })
//   stack-run-error            in the Stack Studio run console          ({ explanation })
//   operation-result           under an operation's result card         ({ explanation })
//   alert-history-detail       in an alert history entry's details      ({ entry })
//   alerts-tab                 an extra tab on the Alerts page          (rendered by AlertsManager)
//   container-create-policy    in the container create dialog           ({ form })
export function buildSlots(features) {
  return features
    .flatMap((f) =>
      (Array.isArray(f.slots) ? f.slots : []).map((s, index) => ({
        order: f.order,
        ...s,
        featureId: f.id,
        key: `${f.id}:${s.slot}:${index}`,
      })),
    )
    .sort((a, b) => a.order - b.order || a.key.localeCompare(b.key));
}

// visibleSlots returns the entries for one slot the current user may see.
export function visibleSlots(entries, name, user, state) {
  return entries.filter((entry) => {
    if (entry.slot !== name) return false;
    if (typeof entry.visible !== 'function') return true;
    try {
      return !!entry.visible(user, state);
    } catch {
      return false;
    }
  });
}
