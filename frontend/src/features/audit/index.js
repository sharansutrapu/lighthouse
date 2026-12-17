export default {
  order: 65,
  routes: [
    {
      path: '/admin/shell-sessions',
      name: 'ShellSessions',
      component: () => import('./ShellSessionsView.vue'),
      meta: { title: 'Shell Sessions', requiresAdmin: true },
    },
    {
      path: '/admin/access-review',
      name: 'AccessReview',
      component: () => import('./AccessReviewView.vue'),
      meta: { title: 'Access Review', requiresAdmin: true },
    },
  ],
  nav: [
    {
      to: '/admin/shell-sessions',
      label: 'Shell Sessions',
      section: 'admin',
      visible: (user) => !!user?.is_admin,
      elements: [
        { tag: 'polyline', attrs: { points: '4 17 10 11 4 5' } },
        { tag: 'line', attrs: { x1: '12', y1: '19', x2: '20', y2: '19' } },
      ],
    },
    {
      to: '/admin/access-review',
      label: 'Access Review',
      section: 'admin',
      visible: (user) => !!user?.is_admin,
      elements: [
        { tag: 'path', attrs: { d: 'M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2' } },
        { tag: 'circle', attrs: { cx: '8.5', cy: '7', r: '4' } },
        { tag: 'polyline', attrs: { points: '17 11 19 13 23 9' } },
      ],
    },
  ],
};
