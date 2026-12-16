export default {
  order: 36,
  routes: [
    {
      path: '/sbom',
      name: 'Sbom',
      component: () => import('./SbomView.vue'),
      meta: { title: 'SBOM Search' },
    },
  ],
  nav: [
    {
      to: '/sbom',
      label: 'SBOM',
      elements: [
        { tag: 'path', attrs: { d: 'M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z' } },
        { tag: 'polyline', attrs: { points: '3.27 6.96 12 12.01 20.73 6.96' } },
        { tag: 'line', attrs: { x1: '12', y1: '22.08', x2: '12', y2: '12' } },
      ],
      visible: (user) => !!user,
    },
  ],
};
