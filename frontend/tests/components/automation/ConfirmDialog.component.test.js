import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import ConfirmDialog from '../../../src/features/automation/ConfirmDialog.vue';
import { resetDom } from '../../helpers/dom.js';
import { $, button, press, settle, text } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

function open(props = {}) {
  wrapper = mount(ConfirmDialog, {
    attachTo: document.body,
    props: { title: 'Delete this rule?', ...props },
    slots: { default: () => h('p', 'This cannot be undone.') },
  });
  return wrapper;
}

test('ConfirmDialog shows the title, the message and Cancel / Confirm', async () => {
  open();
  await settle();
  assert.equal($('h2').textContent, 'Delete this rule?');
  assert.match(text(), /This cannot be undone\./);
  assert.ok($('.au-modal.narrow'));
  assert.equal(button('Confirm').classList.contains('au-btn-primary'), true);
  assert.ok(button('Cancel'));
});

test('ConfirmDialog uses the given label and the danger style for destructive actions', async () => {
  open({ confirmLabel: 'Delete', danger: true });
  await settle();
  const confirm = button('Delete');
  assert.ok(confirm.classList.contains('au-btn-danger'));
  assert.equal(confirm.classList.contains('au-btn-primary'), false);
});

test('ConfirmDialog emits confirm only for the confirm button, cancel for Cancel, Close, Escape and the backdrop', async () => {
  open({ confirmLabel: 'Go' });
  await settle();
  button('Go').click();
  assert.equal(wrapper.emitted('confirm').length, 1);
  assert.equal(wrapper.emitted('cancel'), undefined);

  button('Cancel').click();
  button('Close').click();
  press($('[role="dialog"]'), 'Escape');
  $('.au-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('cancel').length, 4);
  assert.equal(wrapper.emitted('confirm').length, 1);
});

test('ConfirmDialog disables both buttons and says so while the action is running', async () => {
  open({ confirmLabel: 'Delete', busy: true });
  await settle();
  const confirm = button('Working…');
  assert.ok(confirm);
  assert.equal(confirm.disabled, true);
  assert.equal(button('Cancel').disabled, true);
  confirm.click();
  button('Cancel').click();
  assert.equal(wrapper.emitted('confirm'), undefined);
  assert.equal(wrapper.emitted('cancel'), undefined);

  await wrapper.setProps({ busy: false });
  assert.equal(button('Delete').disabled, false);
});
