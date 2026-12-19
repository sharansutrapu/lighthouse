import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import EditorModal from '../../../src/features/container-editor/EditorModal.vue';
import { flush } from '../../helpers/mockApi.js';
import { $, $$, press } from './_helpers.js';

const body = () => h('div', [h('button', { id: 'first' }, 'First'), h('input', { id: 'middle' }), h('button', { id: 'last', 'data-autofocus': '' }, 'Last')]);

function mountModal(props = {}, slots = { default: body }) {
  return mount(EditorModal, { attachTo: document.body, props: { title: 'Settings', ...props }, slots });
}
const dialog = () => $('[role="dialog"]');
const key = (name, init) => document.dispatchEvent(new KeyboardEvent('keydown', { key: name, bubbles: true, cancelable: true, ...init }));

test('EditorModal renders an accessible modal dialog in the body labelled by its title', async () => {
  const wrapper = mountModal();
  await flush();
  const d = dialog();
  assert.ok(d);
  assert.equal(d.getAttribute('aria-modal'), 'true');
  const title = $('h2');
  assert.equal(title.textContent, 'Settings');
  assert.equal(d.getAttribute('aria-labelledby'), title.id);
  assert.equal(wrapper.element.parentElement === null || !wrapper.element.contains?.(d), true, 'teleported out of the component');
  assert.equal($('.ce-modal-foot'), null, 'no footer without a footer slot');
  wrapper.unmount();
  assert.equal(dialog(), null);
});

test('EditorModal applies the size and drawer variants and renders the footer slot', async () => {
  const wrapper = mountModal({ size: 'lg', drawer: true }, { default: body, footer: () => h('button', { id: 'foot' }, 'Done') });
  await flush();
  assert.ok(dialog().classList.contains('ce-modal-lg'));
  assert.ok(dialog().classList.contains('ce-modal-drawer'));
  assert.ok($('.ce-modal-overlay').classList.contains('is-drawer'));
  assert.equal($('.ce-modal-foot #foot').textContent, 'Done');
  wrapper.unmount();
});

test('EditorModal moves focus to the autofocus control, else to the dialog', async () => {
  const withAutofocus = mountModal();
  await flush();
  assert.equal(document.activeElement.id, 'last');
  withAutofocus.unmount();

  const without = mountModal({}, { default: () => h('p', 'text only') });
  await flush();
  assert.equal(document.activeElement, dialog());
  without.unmount();
});

test('EditorModal closes with the close button, the overlay and Escape; not from inside clicks', async () => {
  const wrapper = mountModal();
  await flush();
  $('.ce-modal-head button').click();
  assert.equal(wrapper.emitted('close').length, 1);

  $('.ce-modal').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 1, 'a press inside the dialog keeps it open');
  $('.ce-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2);

  key('Escape');
  assert.equal(wrapper.emitted('close').length, 3);
  key('Enter');
  assert.equal(wrapper.emitted('close').length, 3);
  wrapper.unmount();
});

test('EditorModal cannot be dismissed while busy', async () => {
  const wrapper = mountModal({ busy: true });
  await flush();
  const closeButton = $('.ce-modal-head button');
  assert.equal(closeButton.disabled, true);
  closeButton.click();
  $('.ce-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  key('Escape');
  assert.equal(wrapper.emitted('close'), undefined);

  await wrapper.setProps({ busy: false });
  assert.equal($('.ce-modal-head button').disabled, false);
  key('Escape');
  assert.equal(wrapper.emitted('close').length, 1);
  wrapper.unmount();
});

test('EditorModal wraps Tab and Shift+Tab inside the dialog', async () => {
  const wrapper = mountModal();
  await flush();
  const first = $$('button', dialog()).find((b) => b.getAttribute('aria-label') === 'Close dialog');
  const last = $('#last');
  last.focus();
  const forward = press(dialog(), 'Tab');
  assert.equal(forward.defaultPrevented, true);
  assert.equal(document.activeElement, first);

  const backward = press(dialog(), 'Tab', { shiftKey: true });
  assert.equal(backward.defaultPrevented, true);
  assert.equal(document.activeElement, last);

  $('#middle').focus();
  const inside = press(dialog(), 'Tab');
  assert.equal(inside.defaultPrevented, false, 'Tab between inner controls is left to the browser');
  wrapper.unmount();
});

test('EditorModal keeps focus on the dialog when it has nothing focusable and disabled controls are skipped', async () => {
  const wrapper = mountModal({ busy: true }, { default: () => h('p', 'nothing') });
  await flush();
  // The only control (close) is disabled while busy.
  const event = press(dialog(), 'Tab');
  assert.equal(event.defaultPrevented, true);
  assert.equal(document.activeElement, dialog());
  wrapper.unmount();
});

test('EditorModal pulls focus that escapes the dialog back inside', async () => {
  const outside = document.createElement('button');
  document.body.appendChild(outside);
  const wrapper = mountModal();
  await flush();
  outside.focus();
  await flush();
  assert.ok(dialog().contains(document.activeElement), 'focus returned to the dialog');
  wrapper.unmount();
  outside.remove();
});

test('EditorModal returns focus to the element that opened it', async () => {
  const opener = document.createElement('button');
  document.body.appendChild(opener);
  opener.focus();
  const wrapper = mountModal();
  await flush();
  assert.notEqual(document.activeElement, opener);
  wrapper.unmount();
  assert.equal(document.activeElement, opener);
  opener.remove();
});

test('with stacked dialogs only the topmost reacts to Escape, then the one below does', async () => {
  const lower = mountModal({ title: 'Lower' });
  await flush();
  const upper = mountModal({ title: 'Upper' });
  await flush();
  key('Escape');
  assert.equal(upper.emitted('close').length, 1);
  assert.equal(lower.emitted('close'), undefined);

  upper.unmount();
  await flush();
  key('Escape');
  assert.equal(lower.emitted('close').length, 1);
  lower.unmount();
});

test('EditorModal removes its document listeners when unmounted', async () => {
  const added = [];
  const removed = [];
  const add = document.addEventListener;
  const remove = document.removeEventListener;
  document.addEventListener = (type, fn, ...rest) => { added.push([type, fn]); return add.call(document, type, fn, ...rest); };
  document.removeEventListener = (type, fn, ...rest) => { removed.push([type, fn]); return remove.call(document, type, fn, ...rest); };
  try {
    const wrapper = mountModal();
    await flush();
    wrapper.unmount();
  } finally {
    document.addEventListener = add;
    document.removeEventListener = remove;
  }
  for (const type of ['keydown', 'focusin']) {
    const registered = added.filter(([t]) => t === type);
    assert.equal(registered.length, 1, `${type} listener registered once`);
    assert.ok(removed.some(([t, fn]) => t === type && fn === registered[0][1]), `${type} listener removed`);
  }
});
