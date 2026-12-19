import { createRouter, createWebHistory } from 'vue-router';
import { secureStorage, parseJwt } from '../utils/storage';
import { sharedState } from '../utils/sharedState';
import { apiFetch } from '../utils/apiFetch';
import { hasRefreshToken, refreshSession, storeSessionTokens } from '../utils/authRefresh';
import { featureRoutes } from '../features/registry';

// Route table for the SPA. `meta.requiresAuth`/`requiresAdmin` are enforced
// below in the global navigation guard, not by the components themselves.
const coreRoutes = [
  { path: '/', redirect: to => ({ path: '/dashboard', query: to.query }) },
  { 
    path: '/dashboard', 
    name: 'Dashboard', 
    component: () => import('../views/Dashboard.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Dashboard' }
  },
  { 
    path: '/containers', 
    name: 'Containers', 
    component: () => import('../views/Containers.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Container Management' }
  },
  { 
    path: '/stacks', 
    name: 'Stacks', 
    component: () => import('../views/Stacks.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Stack Studio (Compose)' }
  },
  { 
    path: '/registries', 
    name: 'Registries', 
    component: () => import('../views/Registries.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Private Registries' }
  },
  {
    path: '/nodes',
    name: 'Nodes',
    component: () => import('../views/Nodes.vue'),
    meta: { requiresAuth: true, requiresAdmin: true, requiresHub: true, layout: 'main', title: 'Nodes' }
  },
  {
    path: '/containers/:id',
    name: 'ContainerDetail',
    component: () => import('../views/ContainerDetail.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Container Details' }
  },
  { 
    path: '/images', 
    name: 'Images', 
    component: () => import('../views/Images.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Docker Images' }
  },
  { 
    path: '/volumes', 
    name: 'Volumes', 
    component: () => import('../views/Volumes.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Docker Volumes' }
  },
  { 
    path: '/networks', 
    name: 'Networks', 
    component: () => import('../views/Networks.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Docker Networks' }
  },
  { 
    path: '/logs', 
    name: 'Logs', 
    component: () => import('../views/Logs.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Live Log Stream' }
  },
  {
    path: '/shell',
    name: 'Shell',
    component: () => import('../views/Shell.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Container Shell' }
  },
  { 
    path: '/health', 
    name: 'Health', 
    component: () => import('../views/Health.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'System Health' }
  },
  { 
    path: '/admin', 
    name: 'Admin', 
    component: () => import('../views/Admin.vue'),
    meta: { requiresAuth: true, requiresAdmin: true, layout: 'main', title: 'Admin Control Center' }
  },
  { 
    path: '/audit', 
    name: 'Audit', 
    component: () => import('../views/Audit.vue'),
    meta: { requiresAuth: true, requiresAdmin: true, layout: 'main', title: 'Security Audits' }
  },
  { 
    path: '/gitops', 
    name: 'GitOps', 
    component: () => import('../views/GitOps.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'GitOps Automations' }
  },
  {
    path: '/scans',
    name: 'Scans',
    component: () => import('../views/Scans.vue'),
    meta: { requiresAuth: true, layout: 'main', title: 'Vulnerability Scans' }
  },
  { 
    path: '/login', 
    name: 'Login', 
    component: () => import('../views/Login.vue'),
    meta: { title: 'Sign In' }
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'NotFound',
    component: () => import('../views/NotFound.vue'),
    meta: { title: 'Page Not Found' }
  }
];

// Feature pages (src/features/*) slot in before the Login and NotFound routes
// so the catch-all stays last.
const routes = [...coreRoutes.slice(0, -2), ...featureRoutes, ...coreRoutes.slice(-2)];

const router = createRouter({
  history: createWebHistory(),
  routes
});

// The global navigation guard runs before every route change. It:
// 1. Lazily loads server-side feature flags (GET /api/config) once per session.
// 2. Redeems a one-time OAuth/OIDC exchange code, if present. (Tokens are never
//    accepted from the URL: only this short-lived, single-use code.)
// 3. Enforces requiresAuth/requiresAdmin by inspecting the (client-decoded,
//    unverified) JWT claims — this is a UX convenience only; the backend
//    independently re-validates and re-authorizes every actual API call.
router.beforeEach(async (to, from, next) => {
  if (!sharedState.configLoaded) {
    try {
      const res = await apiFetch('/api/config');
      if (res.ok) {
        const data = await res.json();
        sharedState.envStartPermission = data.allow_start !== false;
        sharedState.envStopPermission = data.allow_stop !== false;
        sharedState.envRestartPermission = data.allow_restart !== false;
        sharedState.envDeletePermission = data.allow_delete !== false;
        sharedState.envShellPermission = data.allow_shell === true;
        sharedState.deploymentMode = data.mode || 'standalone';
        sharedState.localNodeId = data.node_id || '';
        // A failed load is retried on the next navigation instead of leaving
        // permissions and hub gating at their defaults for the whole session.
        sharedState.configLoaded = true;
      }
    } catch (e) {
      console.error('Failed to load auth config:', e);
    }
  }

  // Update Page Title
  const baseTitle = 'LightHouse';
  document.title = to.meta.title ? `${to.meta.title} | ${baseTitle}` : baseTitle;

  // Handle OAuth/OIDC token exchange via the one-time URL code
  if (to.query.code) {
    let exchanged = false;
    try {
      const res = await apiFetch('/api/token/exchange', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `code=${encodeURIComponent(to.query.code)}`
      });
      if (res.ok) {
        const data = await res.json();
        storeSessionTokens(data);
        exchanged = !!data?.access_token;
      }
    } catch (e) {
      console.error('Failed to exchange auth code:', e);
    }
    const q = { ...to.query };
    delete q.code;
    if (!exchanged) q.error = 'Single sign-on could not be completed. Please sign in again.';
    return next({ path: to.path, query: q, replace: true });
  }

  let token = secureStorage.getItem('token');
  let claims = parseJwt(token);
  const isExpired = () => (claims?.exp ? (claims.exp * 1000 < Date.now()) : false);

  // An expired access token with a refresh token still in hand is renewed
  // instead of sending the user back to the login page.
  if (to.meta.requiresAuth && token && isExpired() && hasRefreshToken()) {
    if (await refreshSession(token) === 'refreshed') {
      token = secureStorage.getItem('token');
      claims = parseJwt(token);
    }
  }
  const isAdmin = claims?.is_admin === true;

  if (to.meta.requiresAuth && (!token || isExpired())) {
    if (isExpired()) {
      secureStorage.removeItem('token');
      secureStorage.removeItem('refresh_token');
      secureStorage.removeItem('user');
    }
    next({
      path: '/login',
      query: to.fullPath === '/dashboard' ? to.query : { ...to.query, redirect: to.fullPath },
    });
  } else if (to.meta.requiresAdmin && !isAdmin) {
    next('/dashboard');
  } else if (to.meta.requiresHub && sharedState.configLoaded && sharedState.deploymentMode !== 'hub') {
    next('/dashboard');
  } else if (to.path === '/health' && !isAdmin && claims?.can_view_system_health !== true) {
    next('/dashboard');
  } else {
    next();
  }
});

// Vue Router's built-in scrollBehavior only manages window scrolling, but the
// app's real scroll container is MainLayout's internal `.layout-body` div —
// reset it on every route change so a new page never opens mid-scroll from
// wherever the previous page was left.
router.afterEach((to, from) => {
  if (to.path === from.path) return;
  const body = document.querySelector('.layout-body');
  if (body) body.scrollTop = 0;
});

export default router;
