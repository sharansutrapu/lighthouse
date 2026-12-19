import { defineAsyncComponent } from 'vue';
import { canViewStacks, canCheckStacks } from './stacks.js';
import { canViewRecycleBin } from './recycleBin.js';

// Components load lazily so the feature costs nothing until a page shows it.
const ErrorExplanation = defineAsyncComponent(() => import('./ErrorExplanation.vue'));

// The change-safety feature: stack history and checks, plain-language error
// explanations, the prune preview and the recycle bin.
export default {
  order: 45,
  routes: [
    {
      path: '/recycle-bin',
      name: 'RecycleBin',
      component: () => import('./RecycleBinView.vue'),
      meta: { title: 'Recycle Bin' },
    },
  ],
  nav: [
    {
      to: '/recycle-bin',
      label: 'Recycle Bin',
      // Any signed-in user may open the bin (the server filters the rows), and the
      // sidebar's admin section is only shown to administrators.
      section: 'main',
      visible: (user) => canViewRecycleBin(user),
      elements: [
        { tag: 'polyline', attrs: { points: '3 6 5 6 21 6' } },
        { tag: 'path', attrs: { d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' } },
        { tag: 'line', attrs: { x1: '10', y1: '11', x2: '10', y2: '17' } },
        { tag: 'line', attrs: { x1: '14', y1: '11', x2: '14', y2: '17' } },
      ],
    },
  ],
  slots: [
    {
      slot: 'stack-detail',
      component: defineAsyncComponent(() => import('./StackCheck.vue')),
      visible: (user) => canCheckStacks(user),
    },
    {
      slot: 'stack-detail',
      component: defineAsyncComponent(() => import('./StackHistory.vue')),
      visible: (user) => canViewStacks(user),
    },
    // Where a failed stack action or operation is shown, add what it means.
    { slot: 'stack-run-error', component: ErrorExplanation },
    { slot: 'operation-result', component: ErrorExplanation },
  ],
};
