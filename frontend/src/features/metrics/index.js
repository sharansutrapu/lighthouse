import { defineAsyncComponent } from 'vue';

export default {
  id: 'metrics',
  routes: [
    {
      path: '/timeline',
      name: 'Timeline',
      component: () => import('../../views/MetricsTimelineView.vue'),
      meta: { requiresAuth: true, title: 'Events Timeline' },
    },
    {
      path: '/checks',
      name: 'Checks',
      component: () => import('../../views/MetricsChecksView.vue'),
      meta: { requiresAuth: true, title: 'Uptime Checks' },
    },
    {
      path: '/capacity',
      name: 'Capacity',
      component: () => import('../../views/MetricsCapacityView.vue'),
      meta: { requiresAuth: true, title: 'Capacity Advisor' },
    },
  ],
  nav: [
    {
      section: 'main',
      to: '/timeline',
      label: 'Timeline',
      icon: 'clock',
      order: 62,
      visible: (u) => !!u,
    },
    {
      section: 'main',
      to: '/checks',
      label: 'Uptime Checks',
      icon: 'activity',
      order: 64,
      visible: (u) => !!u,
    },
    {
      section: 'main',
      to: '/capacity',
      label: 'Capacity',
      icon: 'gauge',
      order: 66,
      visible: (u) => !!u && (u.is_admin || u.can_view_system_health),
    },
    {
      section: 'main',
      to: '/health',
      label: 'System Health',
      icon: 'activity',
      order: 68,
      visible: (u) => !!u && !u.is_admin && u.can_view_system_health === true,
    },
  ],
  slots: [
    {
      slot: 'container-detail',
      order: 45,
      component: defineAsyncComponent(() => import('../../components/ContainerMetricsCards.vue')),
      visible: (u) => !!u,
    },
  ],
};
