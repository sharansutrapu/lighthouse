import { defineAsyncComponent } from 'vue';
import { sharedState } from '../../utils/sharedState';
import { buildInboxFeature } from './inboxFeature.js';
import { watchSession } from './inboxStore.js';

// The sidebar badge and the dashboard widget read one shared summary, polled
// every 30 s while somebody is signed in and the tab is visible. A different
// person signing in starts from a clean slate, so nobody briefly sees the
// previous user's numbers.
watchSession(() => sharedState.currentUser?.id ?? null);

export default buildInboxFeature({
  loadView: () => import('./InboxView.vue'),
  widget: defineAsyncComponent(() => import('./NeedsAttentionWidget.vue')),
});
