import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { confirmDialog, resolveConfirm, confirmState, useConfirm } from '../../../src/components/ui/useConfirm.js';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';

let wrapper;
const overlay = () => document.body.querySelector('.modal-overlay');
const dialog = () => document.body.querySelector('[role="dialog"]');
const button = (label) => [...document.body.querySelectorAll('button')].find((b) => b.textContent.trim() === label);
const keydown = (key, init = {}, target = overlay()) => {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(event);
  return event;
};
const open = async (options) => {
  wrapper = mount(ConfirmDialog, { attachTo: document.body });
  const pending = confirmDialog(options);
  await flush();
  return { pending };
};

afterEach(() => {
  resolveConfirm(false);
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

test('variants pick the matching icon and button style', async () => {
  const cases = [
    ['danger', 'error', 'polyline'],
    ['warning', 'warning', 'path[d^="M10.29"]'],
    ['success', 'success', 'circle'],
    ['default', '', 'circle'],
  ];
  for (const [variant, cls, iconSelector] of cases) {
    const { pending } = await open({ title: variant, message: 'm', variant });
    const confirm = dialog().querySelector('.modal-btn.confirm');
    assert.equal(confirm.classList.contains(cls || 'confirm'), true, variant);
    assert.equal(dialog().querySelector('.modal-icon').classList.contains(cls || 'modal-icon'), true);
    assert.ok(dialog().querySelector(`.modal-icon ${iconSelector}`), `${variant} icon`);
    if (variant === 'warning') assert.equal(dialog().querySelector('.modal-icon polyline'), null);
    resolveConfirm(false);
    assert.equal(await pending, false);
    wrapper.unmount();
  }
  wrapper = null;
});

test('details are listed and custom button text replaces the defaults', async () => {
  const { pending } = await open({ title: 'Prune', message: 'These go', details: ['a', 'b'], confirmText: 'Do it', cancelText: 'Never mind' });
  assert.deepEqual([...dialog().querySelectorAll('.ux-confirm-details li')].map((li) => li.textContent), ['a', 'b']);
  assert.ok(button('Do it'));
  button('Never mind').click();
  assert.equal(await pending, false);
});

test('details that are not an array are ignored', async () => {
  const { pending } = await open({ title: 'Prune', message: 'x', details: 'oops' });
  assert.equal(dialog().querySelector('.ux-confirm-details'), null);
  resolveConfirm(true);
  assert.equal(await pending, true);
});

test('focus starts on Cancel and returns to the previously focused element when closed', async () => {
  const trigger = document.createElement('button');
  trigger.textContent = 'opener';
  document.body.appendChild(trigger);
  trigger.focus();
  const { pending } = await open({ title: 'T', message: 'm' });
  assert.equal(document.activeElement, button('Cancel'));
  button('Cancel').click();
  await pending;
  await flush();
  assert.equal(document.activeElement, trigger);
});

test('closing without a recorded opener does not throw and a non-focusable opener is skipped', async () => {
  const { pending } = await open({ title: 'T', message: 'm' });
  button('Cancel').click();
  await pending;
  await flush();
  assert.equal(confirmState.open, false);
  // second cycle: previous element reference was cleared, closing again is a no-op
  confirmState.open = true;
  await flush();
  confirmState.open = false;
  await flush();
});

test('typed confirmation focuses the input first and Enter confirms only when the value matches', async () => {
  const { pending } = await open({ title: 'Delete', message: 'm', requireTyped: 'shop', confirmText: 'Delete' });
  const input = document.body.querySelector('#ux-confirm-typed-input');
  assert.equal(document.activeElement, input);
  assert.match(document.body.querySelector('.ux-typed-label').textContent, /shop/);
  const enter = () => input.dispatchEvent(new KeyboardEvent('keyup', { key: 'Enter', bubbles: true }));

  enter();
  await flush();
  assert.ok(dialog(), 'Enter on an empty value does nothing');

  input.value = ' wrong ';
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flush();
  enter();
  await flush();
  assert.ok(dialog(), 'Enter with a wrong value does nothing');

  input.value = '  shop  ';
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flush();
  assert.equal(button('Delete').disabled, false, 'surrounding whitespace is trimmed');
  enter();
  assert.equal(await pending, true);
  await flush();
  assert.equal(dialog(), null);
  assert.equal(confirmState.typedValue, '', 'the typed value is reset');
});

test('a disabled Confirm cannot be forced through the click handler', async () => {
  const { pending } = await open({ title: 'Delete', message: 'm', requireTyped: 'shop', confirmText: 'Delete' });
  const confirm = button('Delete');
  assert.equal(confirm.disabled, true);
  confirm.click();
  await flush();
  assert.ok(dialog());
  resolveConfirm(false);
  assert.equal(await pending, false);
});

test('Escape cancels and prevents the default; other keys are ignored', async () => {
  const { pending } = await open({ title: 'T', message: 'm' });
  const other = keydown('a');
  assert.equal(other.defaultPrevented, false);
  assert.ok(dialog());
  const esc = keydown('Escape');
  assert.equal(esc.defaultPrevented, true);
  assert.equal(await pending, false);
});

test('a backdrop click cancels but a click inside the dialog does not', async () => {
  const { pending } = await open({ title: 'T', message: 'm' });
  dialog().click();
  await flush();
  assert.ok(dialog());
  overlay().click();
  assert.equal(await pending, false);
});

test('Tab wraps from the last control to the first and Shift+Tab from the first to the last', async () => {
  const { pending } = await open({ title: 'T', message: 'm', requireTyped: 'x', confirmText: 'Go' });
  const input = document.body.querySelector('#ux-confirm-typed-input');
  const cancel = button('Cancel');
  input.value = 'x';
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flush();
  const go = button('Go');
  assert.equal(go.disabled, false);

  go.focus();
  let ev = keydown('Tab');
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, input);

  ev = keydown('Tab', { shiftKey: true });
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, go);

  cancel.focus();
  ev = keydown('Tab');
  assert.equal(ev.defaultPrevented, false, 'a middle control is left to the browser');
  ev = keydown('Tab', { shiftKey: true });
  assert.equal(ev.defaultPrevented, false);

  dialog().focus();
  ev = keydown('Tab', { shiftKey: true });
  assert.equal(ev.defaultPrevented, true, 'Shift+Tab from the dialog container goes to the last control');
  assert.equal(document.activeElement, go);
  resolveConfirm(false);
  await pending;
});

test('Tab inside a dialog with no enabled controls does nothing', async () => {
  const { pending } = await open({ title: 'T', message: 'm' });
  for (const b of dialog().querySelectorAll('button')) b.disabled = true;
  const ev = keydown('Tab');
  assert.equal(ev.defaultPrevented, false);
  resolveConfirm(false);
  await pending;
});

test('a second confirmation supersedes the first, which resolves as cancelled', async () => {
  wrapper = mount(ConfirmDialog, { attachTo: document.body });
  const first = confirmDialog({ title: 'First', message: 'm' });
  const second = confirmDialog({ title: 'Second', message: 'm' });
  await flush();
  assert.equal(await first, false);
  assert.match(dialog().textContent, /Second/);
  button('Confirm').click();
  assert.equal(await second, true);
});

test('useConfirm exposes the shared state and helpers', () => {
  const api = useConfirm();
  assert.equal(api.confirmState, confirmState);
  assert.equal(api.confirm, confirmDialog);
  assert.equal(api.resolveConfirm, resolveConfirm);
  resolveConfirm(true);
});
