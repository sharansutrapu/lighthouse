import './helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h, ref, toRef } from 'vue';
import { mount } from '@vue/test-utils';
import { focusTarget } from '../src/features/supply/focusLogic.js';
import { useDialogKeys } from '../src/features/alerting/dialogFocus.js';
import { useModalA11y } from '../src/composables/useModalA11y.js';
import { flush } from './helpers/mockApi.js';
import { resetDom } from './helpers/dom.js';

const wrappers = [];
afterEach(() => {
  while (wrappers.length) wrappers.pop().unmount();
  resetDom();
});

const press = (key, init = {}) => {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  document.dispatchEvent(event);
  return event;
};

// Dialog is a stand-in modal: `hook(open, root, close)` is the composable under test.
const Dialog = (hook, { buttons = 3, tabindex = true } = {}) => defineComponent({
  props: { open: { type: Boolean, default: true }, onClose: { type: Function, default: () => {} } },
  setup(props) {
    const root = ref(null);
    hook(toRef(props, 'open'), root, () => props.onClose());
    return () => (props.open
      ? h('div', { ref: root, id: 'dlg', ...(tabindex ? { tabindex: '-1' } : {}) },
        Array.from({ length: buttons }, (_, i) => h('button', { id: `b${i}` }, `b${i}`)))
      : null);
  },
});

async function mountDialog(component, props = {}) {
  const opener = document.createElement('button');
  opener.id = 'opener';
  document.body.appendChild(opener);
  opener.focus();
  const wrapper = mount(component, { attachTo: document.body, props });
  wrappers.push(wrapper);
  await flush();
  return { wrapper, opener };
}
const activeId = () => document.activeElement?.id;

test('focusTarget wraps at the ends, lets the browser move elsewhere and handles an empty dialog', () => {
  assert.equal(focusTarget(0, -1, false), null);
  assert.equal(focusTarget(-2, 0, true), null);
  assert.equal(focusTarget(3, -1, false), 0, 'from the dialog itself, Tab goes to the first');
  assert.equal(focusTarget(3, -1, true), 2, 'and Shift+Tab to the last');
  assert.equal(focusTarget(3, 2, false), 0);
  assert.equal(focusTarget(3, 0, true), 2);
  assert.equal(focusTarget(3, 1, false), null);
  assert.equal(focusTarget(3, 1, true), null);
  assert.equal(focusTarget(3, 0, false), null);
  assert.equal(focusTarget(3, 2, true), null);
  assert.equal(focusTarget(1, 0, false), 0);
});

test('useDialogKeys: focus moves into the dialog on open and Escape closes and restores focus', async () => {
  let closed = 0;
  const { wrapper } = await mountDialog(Dialog(useDialogKeys), { open: false, onClose: () => { closed += 1; } });
  assert.equal(activeId(), 'opener');
  await wrapper.setProps({ open: true });
  await flush();
  assert.equal(activeId(), 'b0');
  const escape = press('Escape');
  assert.equal(closed, 1);
  assert.equal(escape.defaultPrevented, false, 'Escape is handled, not blocked');
  await wrapper.setProps({ open: false });
  await flush();
  assert.equal(activeId(), 'opener', 'focus returns to the control that opened the dialog');
  press('Escape');
  assert.equal(closed, 1, 'the listener is gone once the dialog is closed');
});

test('useDialogKeys: Tab and Shift+Tab wrap inside the dialog', async () => {
  const { wrapper } = await mountDialog(Dialog(useDialogKeys), { open: false });
  await wrapper.setProps({ open: true });
  await flush();
  document.getElementById('b2').focus();
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(activeId(), 'b0');
  assert.equal(press('Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(activeId(), 'b2');
  document.getElementById('b1').focus();
  assert.equal(press('Tab').defaultPrevented, false, 'a middle control is left to the browser');
  assert.equal(press('Tab', { shiftKey: true }).defaultPrevented, false);
  assert.equal(press('a').defaultPrevented, false, 'other keys are ignored');
  assert.equal(activeId(), 'b1');
});

test('useDialogKeys: Tab pulls focus back in when it escaped the dialog', async () => {
  const { wrapper, opener } = await mountDialog(Dialog(useDialogKeys), { open: false });
  await wrapper.setProps({ open: true });
  await flush();
  opener.focus();
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(activeId(), 'b0');
});

test('useDialogKeys: a dialog without focusable controls keeps focus on itself', async () => {
  const { wrapper } = await mountDialog(Dialog(useDialogKeys, { buttons: 0 }), { open: false });
  await wrapper.setProps({ open: true });
  await flush();
  assert.equal(activeId(), 'dlg');
  document.getElementById('opener').focus();
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(activeId(), 'dlg');
});

test('useDialogKeys: the listener is removed when the component unmounts', async () => {
  let closed = 0;
  const { wrapper } = await mountDialog(Dialog(useDialogKeys), { open: false, onClose: () => { closed += 1; } });
  await wrapper.setProps({ open: true });
  await flush();
  wrapper.unmount();
  wrappers.pop();
  press('Escape');
  assert.equal(closed, 0);
});

test('useModalA11y: focuses the first control, wraps Tab, and returns focus on close', async () => {
  let closed = 0;
  const { wrapper } = await mountDialog(Dialog(useModalA11y), { onClose: () => { closed += 1; } });
  assert.equal(activeId(), 'b0');
  document.getElementById('b2').focus();
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(activeId(), 'b0');
  assert.equal(press('Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(activeId(), 'b2');
  document.getElementById('b1').focus();
  assert.equal(press('Tab').defaultPrevented, false);
  assert.equal(press('Tab', { shiftKey: true }).defaultPrevented, false);
  const escape = press('Escape');
  assert.equal(closed, 1);
  assert.equal(escape.defaultPrevented, true);
  await wrapper.setProps({ open: false });
  await flush();
  assert.equal(activeId(), 'opener');
});

test('useModalA11y: Tab from outside the dialog goes to the first (or last with Shift) control', async () => {
  const { opener } = await mountDialog(Dialog(useModalA11y));
  opener.focus();
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(activeId(), 'b0');
  opener.focus();
  assert.equal(press('Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(activeId(), 'b2');
});

test('useModalA11y: a dialog without controls becomes focusable itself and traps Tab', async () => {
  const { opener } = await mountDialog(Dialog(useModalA11y, { buttons: 0, tabindex: false }));
  const dlg = document.getElementById('dlg');
  assert.equal(dlg.getAttribute('tabindex'), '-1', 'a tabindex is added so it can take focus');
  assert.equal(document.activeElement, dlg);
  opener.focus();
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(document.activeElement, dlg);
});

test('useModalA11y: only the topmost of stacked modals reacts to Escape', async () => {
  const closes = [];
  const Bottom = Dialog(useModalA11y);
  const Top = Dialog(useModalA11y);
  await mountDialog(Bottom, { onClose: () => closes.push('bottom') });
  const top = mount(Top, { attachTo: document.body, props: { onClose: () => closes.push('top') } });
  wrappers.push(top);
  await flush();
  press('Escape');
  assert.deepEqual(closes, ['top']);
  top.unmount();
  wrappers.pop();
  press('Escape');
  assert.deepEqual(closes, ['top', 'bottom'], 'the lower modal takes over once the top one is gone');
});

test('useModalA11y: accepts a getter for isOpen and stays quiet while closed', async () => {
  const open = ref(false);
  let closed = 0;
  const Getter = defineComponent({
    setup() {
      const root = ref(null);
      useModalA11y(() => open.value, () => root.value, () => { closed += 1; });
      return () => (open.value ? h('div', { ref: root }, [h('button', { id: 'only' }, 'x')]) : null);
    },
  });
  const { opener } = await mountDialog(Getter);
  press('Escape');
  assert.equal(closed, 0, 'closed modals ignore keys');
  open.value = true;
  await flush();
  assert.equal(activeId(), 'only');
  open.value = false;
  await flush();
  assert.equal(document.activeElement, opener);
});
