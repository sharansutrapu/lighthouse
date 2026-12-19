import '../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ConfirmDialog from '../../src/components/ui/ConfirmDialog.vue';
import { confirmDialog, resolveConfirm } from '../../src/components/ui/useConfirm.js';
import { flush } from '../helpers/mockApi.js';

// ConfirmDialog teleports to <body>, so assertions look at the document.
const dialog = () => document.body.querySelector('[role="dialog"]');
const button = (label) => [...document.body.querySelectorAll('button')].find((b) => b.textContent.trim() === label);

test('ConfirmDialog is hidden until a confirmation is requested', async () => {
  const wrapper = mount(ConfirmDialog, { attachTo: document.body });
  assert.equal(dialog(), null);
  wrapper.unmount();
});

test('confirm resolves true; cancel and Escape resolve false (positive and negative paths)', async () => {
  const wrapper = mount(ConfirmDialog, { attachTo: document.body });

  let pending = confirmDialog({ title: 'Remove thing', message: 'Really?', confirmText: 'Remove', variant: 'danger' });
  await flush();
  assert.ok(dialog(), 'dialog is shown');
  assert.match(document.body.textContent, /Remove thing/);
  assert.match(document.body.textContent, /Really\?/);
  button('Remove').click();
  assert.equal(await pending, true);
  await flush();
  assert.equal(dialog(), null, 'dialog closes after confirming');

  pending = confirmDialog({ title: 'Again', message: 'Sure?' });
  await flush();
  button('Cancel').click();
  assert.equal(await pending, false);

  pending = confirmDialog({ title: 'Escape me', message: 'Sure?' });
  await flush();
  dialog().parentElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(await pending, false);

  wrapper.unmount();
});

test('a typed confirmation keeps Confirm disabled until the value matches', async () => {
  const wrapper = mount(ConfirmDialog, { attachTo: document.body });
  const pending = confirmDialog({ title: 'Delete stack', message: 'Type the name', confirmText: 'Delete', requireTyped: 'shop' });
  await flush();

  const input = document.body.querySelector('input[type="text"]');
  const confirm = button('Delete');
  assert.equal(confirm.disabled, true);

  input.value = 'sho';
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flush();
  assert.equal(button('Delete').disabled, true, 'a partial value is not accepted');

  input.value = 'shop';
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flush();
  assert.equal(button('Delete').disabled, false);
  button('Delete').click();
  assert.equal(await pending, true);
  wrapper.unmount();
});

test('unmounting while open resolves the pending confirmation as cancelled', async () => {
  const wrapper = mount(ConfirmDialog, { attachTo: document.body });
  const pending = confirmDialog({ title: 'Leaving', message: 'x' });
  await flush();
  wrapper.unmount();
  assert.equal(await pending, false);
  resolveConfirm(false);
});
