import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import EditorActions from '../../../src/features/container-editor/EditorActions.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, button, setValue, signIn, signOut, unrefLongTimers, byLabel } from './_helpers.js';

const Blank = { render: () => null };
let api;
let wrapper;
let router;
let restoreTimers;

async function setup(container = { id: 'c1', name: 'web' }) {
  signIn();
  restoreTimers = unrefLongTimers();
  api = mockApi({
    'GET /api/containers': { body: [] },
    'GET /api/containers/:id/spec': { body: { spec: { image: 'nginx', ports: [{ container_port: 80 }] } } },
    'POST /api/containers/:id/duplicate': { body: { status: 'applied', result: { data: { id: 'copy0123456789' } } } },
    'POST /api/containers/:id/rename': { body: { status: 'applied' } },
  });
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: Blank },
      { path: '/containers/:id', component: Blank },
      { path: '/containers/:id/edit', component: Blank },
    ],
  });
  router.push('/containers/c1');
  await router.isReady();
  wrapper = mount(EditorActions, { attachTo: document.body, props: { container }, global: { plugins: [router] } });
}

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  restoreTimers?.();
  signOut();
  resetDom();
});

test('EditorActions renders Edit, Duplicate and Rename for an ordinary container', async () => {
  await setup();
  const link = wrapper.find('a.ce-chip');
  assert.equal(link.attributes('href'), '/containers/c1/edit');
  assert.equal(link.text(), 'Edit');
  assert.deepEqual(wrapper.findAll('button.ce-chip').map((b) => b.text()), ['Duplicate', 'Rename']);
  assert.equal(document.querySelector('[role="dialog"]'), null);
});

test('EditorActions renders nothing for platform, remote and id-less containers', async () => {
  for (const container of [{ id: 'c1', name: 'lh', is_platform: true }, { id: 'c1', name: 'r', is_remote: true }, { name: 'ghost' }]) {
    await setup(container);
    assert.equal(wrapper.find('.ce-chip').exists(), false, JSON.stringify(container));
    wrapper.unmount();
    api.restore();
    restoreTimers();
  }
  wrapper = null;
});

test('EditorActions follows the container prop when it changes to an uneditable one', async () => {
  await setup();
  assert.ok(wrapper.find('.ce-chip').exists());
  await wrapper.setProps({ container: { id: 'c1', name: 'web', is_remote: true } });
  assert.equal(wrapper.find('.ce-chip').exists(), false);
});

test('EditorActions opens and closes the Duplicate dialog', async () => {
  await setup();
  await wrapper.findAll('button.ce-chip')[0].trigger('click');
  await flush();
  assert.equal($('h2').textContent, 'Duplicate web');
  button('Cancel').click();
  await flush();
  assert.equal($('[role="dialog"]'), null);
  assert.equal(api.callsTo('POST', '/api/containers/c1/duplicate').length, 0);
});

test('EditorActions opens the copy after a duplicate, refreshing the container list', async () => {
  await setup();
  await wrapper.findAll('button.ce-chip')[0].trigger('click');
  await flush();
  setValue(byLabel('Name of the copy'), 'web-two');
  await flush();
  button('Create copy').click();
  await flush();
  button('Open the copy').click();
  await flush();
  assert.equal(router.currentRoute.value.fullPath, '/containers/copy0123456789');
  assert.equal($('[role="dialog"]'), null);
  assert.equal(api.callsTo('GET', '/api/containers').length, 1);
});

test('EditorActions shows a toast and refreshes the list after a rename', async () => {
  await setup();
  await wrapper.findAll('button.ce-chip')[1].trigger('click');
  await flush();
  assert.equal($('h2').textContent, 'Rename web');
  setValue(byLabel('New name'), 'web-new');
  await flush();
  button('Rename', $('[role="dialog"]')).click();
  await flush();
  button('Done').click();
  await flush();
  assert.equal($('[role="dialog"]'), null);
  assert.deepEqual(api.callsTo('POST', '/api/containers/c1/rename').map((c) => c.json), [{ name: 'web-new' }]);
  assert.equal(sharedState.toast.visible, true);
  assert.equal(sharedState.toast.title, 'Renamed');
  assert.equal(sharedState.toast.message, 'The container is now called web-new');
  assert.equal(api.callsTo('GET', '/api/containers').length, 1);
});

test('EditorActions does not refresh or toast when a rename fails', async () => {
  await setup();
  api.restore();
  api = mockApi({ 'POST /api/containers/:id/rename': { status: 409, body: { error: 'name already in use' } }, 'GET /api/containers': { body: [] } });
  sharedState.toast.visible = false;
  await wrapper.findAll('button.ce-chip')[1].trigger('click');
  await flush();
  setValue(byLabel('New name'), 'taken');
  await flush();
  button('Rename', $('[role="dialog"]')).click();
  await flush();
  button('Back').click();
  await flush();
  assert.equal(sharedState.toast.visible, false);
  assert.equal(api.callsTo('GET', '/api/containers').length, 0);
});
