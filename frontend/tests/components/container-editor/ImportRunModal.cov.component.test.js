import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ImportRunModal from '../../../src/features/container-editor/ImportRunModal.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, button, setValue, text, signIn, signOut, byLabel } from './_helpers.js';

let api;
let wrapper;

async function setup(route) {
  signIn();
  api = mockApi({ 'POST /api/containers/parse-run': route });
  wrapper = mount(ImportRunModal, { attachTo: document.body, props: { currentName: 'api' } });
  await flush();
}

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('a command that sets only the image is summarised with zero variables, ports and mounts and no notes', async () => {
  await setup({ body: { spec: { image: 'nginx:1.27' } } });
  setValue(byLabel('docker run command'), 'docker run nginx:1.27');
  await flush();
  button('Read the command').click();
  await flush(6);
  const summary = text($('.ce-banner-ok'));
  assert.match(summary, /Image nginx:1\.27/);
  assert.match(summary, /0 variables/);
  assert.match(summary, /0 published ports/);
  assert.match(summary, /0 mounts/);
  assert.equal($('.ce-findings'), null);
  assert.equal(button('Use these settings').disabled, false);
});

test('Cancel and the dialog Escape key ask the parent to close', async () => {
  await setup({ body: { spec: { image: 'a' } } });
  button('Cancel').click();
  await flush();
  assert.equal(wrapper.emitted('close').length, 1);
  $('[role="dialog"]').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(wrapper.emitted('close').length, 2);
});
