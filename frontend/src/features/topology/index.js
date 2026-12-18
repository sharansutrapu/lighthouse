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
  ],
  slots: {
    'container-detail': [
      { id: 'topology-blast-radius', component: ContainerBlastRadiusCard, order: 40 },
    ],
  },
}
