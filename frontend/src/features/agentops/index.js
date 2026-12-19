import AgentsAdminView from './AgentsAdminView.vue'
import AiAdminView from './AiAdminView.vue'

export default {
  id: 'agentops',
  routes: [
    {
      path: '/admin/agents',
      name: 'AgentsAdmin',
      component: AgentsAdminView,
      meta: { requiresAuth: true, requiresAdmin: true, title: 'Agent Governance' },
    },
    {
      path: '/admin/ai',
      name: 'AiAdmin',
      component: AiAdminView,
      meta: { requiresAuth: true, requiresAdmin: true, title: 'AI Assists' },
    },
  ],
  nav: [
    { label: 'Agents', to: '/admin/agents', icon: 'shield', section: 'admin', visible: (u) => !!u?.is_admin, order: 80 },
    { label: 'AI Assists', to: '/admin/ai', icon: 'bot', section: 'admin', visible: (u) => !!u?.is_admin, order: 81 },
  ],
  slots: [],
}
