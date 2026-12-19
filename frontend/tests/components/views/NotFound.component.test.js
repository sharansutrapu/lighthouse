import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createRouter, createMemoryHistory } from 'vue-router';
import { mount } from '@vue/test-utils';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import NotFound from '../../../src/views/NotFound.vue';

let wrapper;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

test('NotFound explains the problem and links back to the dashboard', async () => {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/dashboard', component: { template: '<div>dash</div>' } },
      { path: '/:pathMatch(.*)*', component: NotFound },
    ],
  });
  router.push('/nowhere');
  await router.isReady();
  wrapper = mount(NotFound, { attachTo: document.body, global: { plugins: [router] } });
  assert.match(wrapper.text(), /404/);
  assert.match(wrapper.text(), /Resource Not Found/);
  const link = wrapper.find('a');
  assert.equal(link.attributes('href'), '/dashboard');
  assert.match(link.text(), /Return to Dashboard/);

  await link.trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.path, '/dashboard');
});
