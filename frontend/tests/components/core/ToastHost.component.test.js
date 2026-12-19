import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ToastHost from '../../../src/components/ui/ToastHost.vue';
import { showToast, sharedState } from '../../../src/utils/sharedState.js';
import { flush } from '../../helpers/mockApi.js';
import { resetSession } from './_helpers.js';

test('ToastHost renders nothing while no toast is visible', () => {
  resetSession();
  const wrapper = mount(ToastHost, { attachTo: document.body });
  assert.equal(wrapper.find('.toast-notification').exists(), false);
  wrapper.unmount();
});

test('success toast is a polite status; error toast is an assertive alert', async () => {
  resetSession();
  const wrapper = mount(ToastHost, { attachTo: document.body });
  showToast('Saved', 'All good', 'success');
  await flush(1);
  let toast = wrapper.get('.toast-notification');
  assert.ok(toast.classes().includes('success'));
  assert.equal(toast.attributes('role'), 'status');
  assert.equal(toast.attributes('aria-live'), 'polite');
  assert.equal(toast.get('h4').text(), 'Saved');
  assert.equal(toast.get('p').text(), 'All good');

  showToast('Broken', 'It failed', 'error');
  await flush(1);
  toast = wrapper.get('.toast-notification');
  assert.ok(toast.classes().includes('error'));
  assert.equal(toast.attributes('role'), 'alert');
  assert.equal(toast.attributes('aria-live'), 'assertive');
  assert.equal(toast.get('h4').text(), 'Broken');

  showToast('Careful', 'Heads up', 'warning');
  await flush(1);
  assert.ok(wrapper.get('.toast-notification').classes().includes('warning'));
  wrapper.unmount();
  sharedState.toast.visible = false;
  resetSession();
});

test('close button dismisses the toast', async () => {
  resetSession();
  const wrapper = mount(ToastHost, { attachTo: document.body });
  showToast('Hi', 'there');
  await flush(1);
  const close = wrapper.get('button.toast-close');
  assert.ok(close.attributes('aria-label'), 'close button is labelled for screen readers');
  await close.trigger('click');
  assert.equal(sharedState.toast.visible, false);
  await flush(2);
  assert.equal(document.body.querySelector('.toast-notification'), null);
  wrapper.unmount();
});

test('a toast hides itself after 4 seconds and a newer toast restarts the timer', async (t) => {
  resetSession();
  t.mock.timers.enable({ apis: ['setTimeout'] });
  showToast('One', 'first');
  t.mock.timers.tick(3000);
  showToast('Two', 'second');
  t.mock.timers.tick(3000);
  assert.equal(sharedState.toast.visible, true, 'earlier timer must not hide the newer toast');
  t.mock.timers.tick(1000);
  assert.equal(sharedState.toast.visible, false);
  t.mock.timers.reset();
  resetSession();
});
