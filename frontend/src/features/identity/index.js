// Account & security (two-factor authentication, sessions, access tokens) for
// every signed-in user, and the administrator's identity settings (OIDC, MFA
// policy). main.js sends accounts that must enrol in MFA to /account.
export default {
  order: 60,
  routes: [
    {
      path: '/account',
      name: 'Account',
      component: () => import('./AccountView.vue'),
      meta: { title: 'Account & Security' },
    },
    {
      path: '/admin/identity',
      name: 'IdentityAdmin',
      component: () => import('./IdentityAdminView.vue'),
      meta: { title: 'Identity Settings', requiresAdmin: true },
    },
  ],
  nav: [
    {
      to: '/account',
      label: 'Account',
      elements: [
        { tag: 'path', attrs: { d: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2' } },
        { tag: 'circle', attrs: { cx: '12', cy: '7', r: '4' } },
      ],
      visible: (user) => !!user,
    },
    {
      to: '/admin/identity',
      label: 'Identity',
      section: 'admin',
      elements: [
        { tag: 'rect', attrs: { x: '3', y: '11', width: '18', height: '11', rx: '2', ry: '2' } },
        { tag: 'path', attrs: { d: 'M7 11V7a5 5 0 0 1 10 0v4' } },
      ],
      visible: (user) => !!user?.is_admin,
    },
  ],
};
