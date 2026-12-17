import { defineAsyncComponent } from 'vue';
import { canManagePolicy, canSimulatePolicy } from './helpers.js';

export default {
  order: 42,
  routes: [
    {
      path: '/approvals',
      name: 'Approvals',
      component: () => import('./ApprovalsView.vue'),
      meta: { title: 'Approvals & Break-Glass' },
    },
    {
      path: '/admin/policy',
      name: 'PolicyAdmin',
      component: () => import('./PolicyAdminView.vue'),
      meta: { title: 'Policy Guardrails', requiresAdmin: true },
    },
  ],
  nav: [
    {
      to: '/approvals',
      label: 'Approvals',
      section: 'main',
      elements: [
        { tag: 'path', attrs: { d: 'M9 11l3 3L22 4' } },
        { tag: 'path', attrs: { d: 'M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11' } },
      ],
    },
    {
      to: '/admin/policy',
      label: 'Policy',
      section: 'admin',
      visible: (user) => canManagePolicy(user),
      elements: [
        { tag: 'path', attrs: { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' } },
        { tag: 'line', attrs: { x1: '12', y1: '8', x2: '12', y2: '12' } },
        { tag: 'line', attrs: { x1: '12', y1: '16', x2: '12.01', y2: '16' } },
      ],
    },
  ],
  slots: [
    {
      slot: 'stack-detail',
      component: defineAsyncComponent(() => import('./PolicyStackCheck.vue')),
      visible: (user) => canSimulatePolicy(user),
    },
    {
      slot: 'container-create-policy',
      component: defineAsyncComponent(() => import('./PolicyCreateCheck.vue')),
      visible: (user) => canSimulatePolicy(user),
    },
  ],
};
