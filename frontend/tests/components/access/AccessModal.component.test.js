import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import AccessModal from '../../../src/features/access/AccessModal.vue';
import { flush, resetState } from './_helpers.js';

let wrapper;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetState();
});

const dialog = () => document.body.querySelector('[role="dialog"]');
const key = (el, k, extra = {}) => {
  const event = new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...extra });
  el.dispatchEvent(event);
  return event;
};

async function mountModal({ props = {}, body = [h('input', { id: 'a' }), h('button', { id: 'z' }, 'Last')] } = {}) {
  wrapper = mount(AccessModal, { props: { title: 'Edit thing', ...props }, slots: { default: () => body }, attachTo: document.body });
  await flush();
}

test('renders a labelled modal dialog with its title and content, teleported to the body', async () => {
  await mountModal();
  const heading = dialog().querySelector('h2');
  assert.equal(heading.textContent, 'Edit thing');
  assert.equal(dialog().getAttribute('aria-labelledby'), heading.id);
  assert.equal(dialog().getAttribute('aria-modal'), 'true');
  assert.ok(dialog().querySelector('#a'));
});

test('focus moves to the first focusable element, or to the dialog when there is none', async () => {
  await mountModal();
  assert.equal(document.activeElement.id, 'a');
  wrapper.unmount();
  await mountModal({ body: [h('p', 'only text')] });
  assert.equal(document.activeElement, dialog());
});

test('Escape closes (and does not bubble); while busy it does not', async () => {
  await mountModal();
  let leaked = false;
  document.body.addEventListener('keydown', () => { leaked = true; }, { once: true });
  key(dialog(), 'Escape');
  assert.equal(wrapper.emitted('close').length, 1);
  assert.equal(leaked, false);
  await wrapper.setProps({ busy: true });
  key(dialog(), 'Escape');
  assert.equal(wrapper.emitted('close').length, 1);
});

test('a click on the backdrop closes unless busy; a click inside does not', async () => {
  await mountModal();
  dialog().dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  const backdrop = document.body.querySelector('.acc-modal-backdrop');
  await wrapper.setProps({ busy: true });
  backdrop.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  await wrapper.setProps({ busy: false });
  backdrop.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 1);
});

test('Tab and Shift+Tab wrap around inside the dialog', async () => {
  await mountModal();
  const first = document.getElementById('a');
  const last = document.getElementById('z');
  last.focus();
  assert.equal(key(last, 'Tab').defaultPrevented, true);
  assert.equal(document.activeElement, first);
  assert.equal(key(first, 'Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(document.activeElement, last);
  first.focus();
  assert.equal(key(first, 'Tab').defaultPrevented, false);
});

test('Tab is swallowed when nothing inside can take focus', async () => {
  await mountModal({ body: [h('p', 'x')] });
  assert.equal(key(dialog(), 'Tab').defaultPrevented, true);
});

test('focus returns to the opening control on close', async () => {
  const opener = document.createElement('button');
  document.body.appendChild(opener);
  opener.focus();
  await mountModal();
  wrapper.unmount();
  wrapper = null;
  assert.equal(document.activeElement, opener);
});

test('when the focused control is disabled by a re-render, focus is pulled back to the dialog', async () => {
  await mountModal({ body: [h('button', { id: 'z' }, 'Save')] });
  const button = document.getElementById('z');
  assert.equal(document.activeElement, button);
  button.disabled = true;
  await wrapper.setProps({ busy: true });
  await flush();
  assert.equal(document.activeElement, dialog());
});
