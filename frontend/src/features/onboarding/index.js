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
    { label: 'Doctor', to: '/doctor', icon: 'stethoscope', adminOnly: true, order: 85 },
  ],
  slots: {
    'dashboard-top': [
      { id: 'onboarding-demo-banner', component: DemoBanner, order: 1 },
      { id: 'onboarding-setup-card', component: SetupHealthCard, order: 5 },
    ],
  },
}
