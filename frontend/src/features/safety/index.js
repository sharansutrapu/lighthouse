import { defineAsyncComponent } from 'vue';
import { canViewStacks, canCheckStacks } from './stacks.js';

// Components load lazily so the feature costs nothing until a page shows it.
const ErrorExplanation = defineAsyncComponent(() => import('./ErrorExplanation.vue'));

// The change-safety feature: stack history and checks, plain-language error
// explanations, the prune preview and the recycle bin.
export default {
  order: 45,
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
