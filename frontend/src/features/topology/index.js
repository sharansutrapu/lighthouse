import TopologyView from './TopologyView.vue'
import DiagnosticsView from './DiagnosticsView.vue'
import ContainerBlastRadiusCard from './ContainerBlastRadiusCard.vue'

export default {
  id: 'topology',
  routes: [
    {
      path: '/topology',
      name: 'Topology',
      component: TopologyView,
      meta: { requiresAuth: true, title: 'Topology' },
    },
    {
      path: '/diagnostics',
      name: 'Diagnostics',
      component: DiagnosticsView,
      meta: { requiresAuth: true, title: 'Network & Volume Diagnostics' },
    },
  ],
  nav: [
    { label: 'Topology', to: '/topology', icon: 'share-2', order: 35 },
    { label: 'Diagnostics', to: '/diagnostics', icon: 'activity', order: 36 },
  ],
  slots: [
    { slot: 'container-detail', component: ContainerBlastRadiusCard, order: 40 },
  ],
}
