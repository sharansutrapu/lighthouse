import { defineAsyncComponent } from 'vue';

// Alerting v2 screens. They extend the Control Center's alert manager and add
// one page of their own:
//
//   slot "alerts-tab"            extra tabs of AlertsManager; the entry's `tab`
//                                ({ id, label }) names the tab and the component
//                                is mounted while the tab is open
//   slot "alert-history-detail"  extra detail in the alert-history dialog
//                                ({ entry }: the history row)
//   route /incidents             incidents for admins and for anyone with the
//                                System Health permission (the server limits
//                                what they see to the containers they may see)

const isAdmin = (user) => user?.is_admin === true;
const canSeeIncidents = (user) => user?.is_admin === true || user?.can_view_system_health === true;

export default {
  order: 45,
  routes: [
    {
      path: '/incidents',
      name: 'Incidents',
      component: () => import('./IncidentsView.vue'),
      meta: { title: 'Alert Incidents' },
    },
  ],
  nav: [
    {
      to: '/incidents',
      label: 'Incidents',
      visible: canSeeIncidents,
      elements: [
        { tag: 'path', attrs: { d: 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z' } },
        { tag: 'line', attrs: { x1: '12', y1: '9', x2: '12', y2: '13' } },
        { tag: 'line', attrs: { x1: '12', y1: '17', x2: '12.01', y2: '17' } },
      ],
    },
  ],
  slots: [
    {
      slot: 'alerts-tab',
      tab: { id: 'incidents', label: 'Incidents' },
      component: defineAsyncComponent(() => import('./IncidentsPanel.vue')),
      visible: isAdmin,
    },
    {
      slot: 'alerts-tab',
      tab: { id: 'silences', label: 'Silences' },
      component: defineAsyncComponent(() => import('./SilencesPanel.vue')),
      visible: isAdmin,
    },
    {
      slot: 'alerts-tab',
      tab: { id: 'channels', label: 'Channels' },
      component: defineAsyncComponent(() => import('./ChannelsPanel.vue')),
      visible: isAdmin,
    },
    {
      slot: 'alert-history-detail',
      component: defineAsyncComponent(() => import('./HistoryExtras.vue')),
      visible: isAdmin,
    },
  ],
};
