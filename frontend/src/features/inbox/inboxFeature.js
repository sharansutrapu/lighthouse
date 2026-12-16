import { inboxBadge } from './inboxHelpers.js';
import { inboxState } from './inboxStore.js';

// buildInboxFeature assembles the feature descriptor the app's registry reads
// (see features/nav.js). The lazy view and widget are passed in so this file
// stays free of Vue components and can be tested on its own.
export function buildInboxFeature({ loadView, widget }) {
  return {
    order: 10,
    routes: [
      {
        path: '/inbox',
        name: 'Inbox',
        component: loadView,
        meta: { title: 'Attention Inbox' },
      },
    ],
    nav: [
      {
        to: '/inbox',
        label: 'Inbox',
        elements: [
          { tag: 'polyline', attrs: { points: '22 12 16 12 14 15 10 15 8 12 2 12' } },
          {
            tag: 'path',
            attrs: { d: 'M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z' },
          },
        ],
        // open critical + high items; nothing is shown when there are none
        badge: () => inboxBadge(inboxState.summary),
      },
    ],
    slots: [{ slot: 'dashboard-top', component: widget }],
  };
}
