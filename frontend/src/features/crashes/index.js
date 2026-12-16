import { defineAsyncComponent } from 'vue';

// Crash reports ("last words"): a list and a detail page for every unexpected
// container death, a "Why did it restart?" card on the container page.
export default {
  order: 20,
  routes: [
    {
      path: '/crashes',
      name: 'Crashes',
      component: () => import('./CrashesView.vue'),
      meta: { title: 'Crash Reports' },
    },
    {
      path: '/crashes/:id',
      name: 'CrashDetail',
      component: () => import('./CrashDetailView.vue'),
      meta: { title: 'Crash Report' },
    },
  ],
  nav: [
    {
      to: '/crashes',
      label: 'Crashes',
      elements: [
        { tag: 'path', attrs: { d: 'M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z' } },
        { tag: 'line', attrs: { x1: '12', y1: '9', x2: '12', y2: '13' } },
        { tag: 'line', attrs: { x1: '12', y1: '17', x2: '12.01', y2: '17' } },
      ],
    },
  ],
  slots: [
    {
      slot: 'container-detail',
      component: defineAsyncComponent(() => import('./CrashCard.vue')),
    },
  ],
};
