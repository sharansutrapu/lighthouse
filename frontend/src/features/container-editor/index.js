import { defineAsyncComponent } from 'vue';
import { userCanStart } from '../../utils/sharedState';

// The container editor: edit a container as a recreate-with-diff, plus
// duplicate, rename, compose export and docker run import. The page is reached
// from the Edit button this feature adds to a container's action row.
export default {
  order: 40,
  routes: [
    {
      path: '/containers/:id/edit',
      name: 'ContainerEditor',
      component: () => import('./ContainerEditorView.vue'),
      meta: { title: 'Edit Container' },
    },
  ],
  slots: [
    {
      slot: 'container-detail-actions',
      component: defineAsyncComponent(() => import('./EditorActions.vue')),
      // The same rule the server applies: administrators, or accounts that may start
      // containers while the server allows it.
      visible: (user) => userCanStart(user),
    },
  ],
};
