export default {
  order: 30,
  routes: [
    {
      path: '/operations',
      name: 'Operations',
      component: () => import('./OperationsView.vue'),
      meta: { title: 'Operations Catalog' },
    },
  ],
  nav: [
    {
      to: '/operations',
      label: 'Operations',
      elements: [
        { tag: 'polygon', attrs: { points: '13 2 3 14 12 14 11 22 21 10 12 10 13 2' } },
      ],
    },
  ],
};
