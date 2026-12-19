import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import ModalShell from '../../../src/features/inbox/ModalShell.vue';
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

async function mountShell({ props = {}, body = [h('input', { id: 'a' }), h('input', { id: 'b' })], actions = [h('button', { id: 'ok' }, 'OK')] } = {}) {
  wrapper = mount(ModalShell, {
    props: { title: 'Confirm it', ...props },
    slots: { default: () => body, actions: () => actions },
    attachTo: document.body,
  });
  await flush();
  return wrapper;
}

test('renders a labelled modal dialog with its title, body and actions, teleported to the body', async () => {
  await mountShell();
  const el = dialog();
  assert.ok(el);
  assert.equal(el.getAttribute('aria-modal'), 'true');
  const heading = el.querySelector('h2');
  assert.equal(heading.textContent, 'Confirm it');
  assert.equal(el.getAttribute('aria-labelledby'), heading.id);
  assert.ok(el.querySelector('#a'));
  assert.ok(el.querySelector('.inbox-modal-actions #ok'));
  assert.equal(wrapper.element.querySelector?.('[role="dialog"]') ?? null, null, 'not rendered inside the wrapper');
});

test('each dialog gets its own title id', async () => {
  await mountShell();
  const first = dialog().querySelector('h2').id;
  const second = mount(ModalShell, { props: { title: 'Other' }, attachTo: document.body });
  await flush();
  const ids = [...document.body.querySelectorAll('[role="dialog"] h2')].map((n) => n.id);
  assert.equal(new Set(ids).size, 2);
  assert.ok(ids.includes(first));
  second.unmount();
});

test('focus moves to the data-autofocus element, else the first focusable, else the panel', async () => {
  await mountShell({ body: [h('input', { id: 'a' }), h('input', { id: 'b', 'data-autofocus': '' })] });
  assert.equal(document.activeElement.id, 'b');
  wrapper.unmount();

  await mountShell();
  assert.equal(document.activeElement.id, 'a');
  wrapper.unmount();

  await mountShell({ body: [h('p', 'text only')], actions: [] });
  assert.equal(document.activeElement, dialog());
});

test('Escape emits close and does not reach listeners further up', async () => {
  await mountShell();
  let leaked = false;
  document.body.addEventListener('keydown', () => { leaked = true; }, { once: true });
  key(dialog(), 'Escape');
  assert.equal(wrapper.emitted('close').length, 1);
  assert.equal(leaked, false, 'propagation is stopped');
});

test('while busy, Escape and a click on the backdrop do not close the dialog', async () => {
  await mountShell({ props: { busy: true } });
  key(dialog(), 'Escape');
  document.body.querySelector('.inbox-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  await wrapper.setProps({ busy: false });
  key(dialog(), 'Escape');
  assert.equal(wrapper.emitted('close').length, 1);
});

test('clicking the backdrop closes, clicking inside the panel does not', async () => {
  await mountShell();
  dialog().dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  document.body.querySelector('.inbox-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 1);
});

test('Tab wraps from the last focusable to the first, and Shift+Tab from the first to the last', async () => {
  await mountShell();
  const ok = document.getElementById('ok');
  const a = document.getElementById('a');
  ok.focus();
  assert.equal(key(ok, 'Tab').defaultPrevented, true);
  assert.equal(document.activeElement, a);

  assert.equal(key(a, 'Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(document.activeElement, ok);

  document.getElementById('b').focus();
  assert.equal(key(document.activeElement, 'Tab').defaultPrevented, false, 'tabbing in the middle is left to the browser');
});

test('Tab with nothing focusable is swallowed so focus cannot leave the dialog', async () => {
  await mountShell({ body: [h('p', 'x')], actions: [] });
  assert.equal(key(dialog(), 'Tab').defaultPrevented, true);
});

test('other keys are ignored', async () => {
  await mountShell();
  assert.equal(key(dialog(), 'a').defaultPrevented, false);
  assert.equal(wrapper.emitted('close'), undefined);
});

test('focus returns to the element that opened the dialog when it closes', async () => {
  const opener = document.createElement('button');
  document.body.appendChild(opener);
  opener.focus();
  await mountShell();
  assert.notEqual(document.activeElement, opener);
  wrapper.unmount();
  wrapper = null;
  assert.equal(document.activeElement, opener);
  assert.equal(dialog(), null);
});

test('when the focused control becomes disabled, focus is pulled back into the dialog', async () => {
  await mountShell({ props: {}, body: [], actions: [h('button', { id: 'ok' }, 'OK')] });
  const ok = document.getElementById('ok');
  assert.equal(document.activeElement, ok);
  ok.disabled = true;
  await wrapper.setProps({ busy: true });
  await flush();
  assert.equal(document.activeElement, dialog());
});
