import CatalogView from './CatalogView.vue'
import StackCatalogActions from './StackCatalogActions.vue'

export default {
  id: 'catalog',
  routes: [
    {
      path: '/catalog',
      name: 'Catalog',
      component: CatalogView,
      meta: { requiresAuth: true, title: 'App Catalog' },
    },
  ],
  nav: [
    { label: 'Catalog', to: '/catalog', icon: 'grid', order: 25 },
  ],
  slots: {
    'stack-detail': [
      { id: 'catalog-stack-actions', component: StackCatalogActions, order: 20 },
    ],
  },
}
