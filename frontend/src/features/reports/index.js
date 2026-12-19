import ReportsView from './ReportsView.vue'
import OnCallView from './OnCallView.vue'
import MspView from './MspView.vue'

export default {
  id: 'reports',
  routes: [
    {
      path: '/reports',
      name: 'Reports',
      component: ReportsView,
      meta: { requiresAuth: true, requiresAdmin: true, title: 'Ops Reports' },
    },
    {
      path: '/oncall',
      name: 'OnCall',
      component: OnCallView,
      meta: { requiresAuth: true, title: 'On-Call Rotations' },
    },
    {
      path: '/msp',
      name: 'Msp',
      component: MspView,
      meta: { requiresAuth: true, requiresAdmin: true, title: 'Scoped MSP' },
    },
  ],
  nav: [
    { label: 'Reports', to: '/reports', icon: 'file-text', visible: (u) => !!u?.is_admin, order: 70 },
    { label: 'On-Call', to: '/oncall', icon: 'phone', visible: (u) => !!u, order: 72 },
    { label: 'MSP Tenants', to: '/msp', icon: 'users', section: 'admin', visible: (u) => !!u?.is_admin, order: 74 },
  ],
  slots: [],
}
