import { defineAsyncComponent } from 'vue';

// Fleet posture (F-11) and runtime detections (F-12). Everyone who is signed in
// gets both pages: the API only returns what the account may see, and host-level
// findings and the global score are offered to administrators and accounts with
// system health access.
export default {
  order: 60,
  routes: [
    {
      path: '/posture',
      name: 'Posture',
      component: () => import('./PostureView.vue'),
      meta: { title: 'Security Posture' },
    },
    {
      path: '/detections',
      name: 'Detections',
      component: () => import('./DetectionsView.vue'),
      meta: { title: 'Runtime Detections' },
    },
  ],
  nav: [
    {
      to: '/posture',
      label: 'Posture',
      visible: (user) => !!user,
      elements: [
        { tag: 'path', attrs: { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' } },
        { tag: 'polyline', attrs: { points: '9 12 11.2 14.2 15.5 9.8' } },
      ],
    },
    {
      to: '/detections',
      label: 'Detections',
      visible: (user) => !!user,
      elements: [
        { tag: 'path', attrs: { d: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z' } },
        { tag: 'circle', attrs: { cx: '12', cy: '12', r: '3' } },
      ],
    },
  ],
  slots: [
    {
      slot: 'container-detail',
      component: defineAsyncComponent(() => import('./PostureCard.vue')),
      visible: (user) => !!user,
    },
  ],
};
