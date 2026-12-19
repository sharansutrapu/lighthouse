import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ComposeModal from '../../../src/features/container-editor/ComposeModal.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, button, text, signIn, signOut } from './_helpers.js';

let api;
let wrapper;

async function setup(route, container = { id: 'c1', name: 'web' }) {
  signIn();
  api = mockApi({ 'GET /api/containers/:id/compose': route });
  wrapper = mount(ComposeModal, { attachTo: document.body, props: { container } });
  await flush(6);
}

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('a reply without a body shows an empty file that cannot be downloaded or copied', async () => {
  await setup({ text: 'null' });
  assert.equal($('[role="alert"]'), null);
  assert.equal(button('Download').disabled, true);
  assert.equal(button('Copy').disabled, true);
  assert.equal($('.ce-findings'), null);
});

test('warnings that are not a list are ignored', async () => {
  await setup({ body: { yaml: 'a: 1', service: 'web', warnings: 'careful' } });
  assert.equal($('.ce-findings'), null);
  assert.match(text(), /a: 1/);
});

test('the Close button and Escape both ask the parent to close', async () => {
  await setup({ body: { yaml: 'a: 1' } });
  button('Close').click();
  await flush();
  assert.equal(wrapper.emitted('close').length, 1);
  $('[role="dialog"]').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(wrapper.emitted('close').length, 2);
});

test('the download is named after the container when the server names no service', async () => {
  await setup({ body: { yaml: 'a: 1' } }, { id: 'c1', name: 'cache' });
  const realCreate = URL.createObjectURL;
  const realClick = window.HTMLAnchorElement.prototype.click;
  const names = [];
  URL.createObjectURL = () => 'blob:fake';
  window.HTMLAnchorElement.prototype.click = function click() { names.push(this.download); };
  try {
    button('Download').click();
    await flush();
  } finally {
    URL.createObjectURL = realCreate;
    window.HTMLAnchorElement.prototype.click = realClick;
  }
  assert.deepEqual(names, ['cache.compose.yaml']);
});
