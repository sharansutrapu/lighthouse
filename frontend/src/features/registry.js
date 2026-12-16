import { normalizeFeatures, buildRoutes, buildNav, buildSlots } from './nav.js';

// Every folder src/features/<id>/ with an index.js is a feature. Vite resolves
// the glob at build time, so adding a feature never means editing the router or
// the sidebar. See nav.js for the shape of a feature module.
const modules = import.meta.glob('./*/index.js', { eager: true });

export const features = normalizeFeatures(
  Object.entries(modules).map(([path, mod]) => [path.split('/')[1], mod]),
);

export const featureRoutes = buildRoutes(features);
export const featureNav = buildNav(features);
export const featureSlots = buildSlots(features);
