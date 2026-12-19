import DoctorView from './DoctorView.vue'
import SetupWizardView from './SetupWizardView.vue'
import SetupHealthCard from './SetupHealthCard.vue'
import DemoBanner from './DemoBanner.vue'

export default {
  id: 'onboarding',
  routes: [
    {
      path: '/doctor',
      name: 'Doctor',
      component: DoctorView,
      meta: { requiresAuth: true, requiresAdmin: true, title: 'System Doctor' },
    },
    {
      path: '/setup',
      name: 'SetupWizard',
      component: SetupWizardView,
      meta: { requiresAuth: true, title: 'Setup Wizard' },
    },
  ],
  nav: [
    { label: 'Doctor', to: '/doctor', icon: 'stethoscope', section: 'admin', visible: (u) => !!u?.is_admin, order: 85 },
  ],
  slots: [
    { slot: 'dashboard-top', component: DemoBanner, order: 1 },
    { slot: 'dashboard-top', component: SetupHealthCard, order: 5, visible: (u) => !!u?.is_admin },
  ],
}
