import { defineAsyncComponent } from 'vue';

// Projects, environments and owners, plus the access explainer for
// administrators. The Ownership card appears on every container's page.
export default {
  order: 45,
  routes: [
    {
      path: '/projects',
      name: 'Projects',
      component: () => import('./ProjectsView.vue'),
      meta: { title: 'Projects' },
    },
    {
      path: '/admin/access',
      name: 'Access',
      component: () => import('./AccessView.vue'),
      meta: { title: 'Access', requiresAdmin: true },
    },
  ],
  nav: [
    {
      to: '/projects',
      label: 'Projects',
      section: 'main',
      elements: [
        { tag: 'path', attrs: { d: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z' } },
      ],
    },
    {
      to: '/admin/access',
      label: 'Access',
      section: 'admin',
      elements: [
        { tag: 'path', attrs: { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' } },
        { tag: 'path', attrs: { d: 'M9 12l2 2 4-4' } },
      ],
      visible: (user) => !!user?.is_admin,
    },
  ],
  slots: [
    {
      slot: 'container-detail',
      component: defineAsyncComponent(() => import('./OwnershipCard.vue')),
      visible: (user) => !!user,
    },
  ],
};
