import { defineAsyncComponent } from 'vue';

// Automation: schedules, maintenance windows and guarded automation rules, on
// one page with tabs. The dashboard also gets a notice while a maintenance
// window is in force.
export default {
  order: 40,
  routes: [
    {
      path: '/automation',
      name: 'Automation',
      component: () => import('./AutomationView.vue'),
      meta: { title: 'Automation' },
    },
  ],
  nav: [
    {
      to: '/automation',
      label: 'Automation',
      elements: [
        { tag: 'circle', attrs: { cx: '12', cy: '12', r: '10' } },
        { tag: 'polyline', attrs: { points: '12 6 12 12 16 14' } },
      ],
    },
  ],
  slots: [
    {
      slot: 'dashboard-top',
      component: defineAsyncComponent(() => import('./MaintenanceBanner.vue')),
    },
  ],
};
