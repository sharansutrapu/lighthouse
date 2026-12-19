import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import PstModal from '../../../src/features/posture/PstModal.vue';
import { harness, q, qa, key, click, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const mountModal = (props = {}, slots = {}) =>
  h.mount(PstModal, {
    props: { title: 'Dialog title', ...props },
    slots: { default: '<button id="first">One</button><button id="second" data-autofocus>Two</button>', footer: '<button id="last">Last</button>', ...slots },
  });

test('renders an accessible dialog labelled by its title, teleported to body', async () => {
  mountModal();
  await flush();
  const dialog = q('[role="dialog"]');
  assert.equal(dialog.getAttribute('aria-modal'), 'true');
  const title = q('h2');
  assert.equal(title.textContent, 'Dialog title');
  assert.equal(dialog.getAttribute('aria-labelledby'), title.id);
  assert.equal(q('footer button#last') !== null, true);
  assert.equal(dialog.classList.contains('pst-drawer'), false);
});

test('drawer mode adds drawer classes and the footer is omitted without a slot', async () => {
  h.mount(PstModal, { props: { title: 'D', drawer: true }, slots: { default: 'body' } });
  assert.ok(q('.pst-drawer'));
  assert.ok(q('.pst-backdrop-drawer'));
  assert.equal(q('footer'), null);
});

test('distinct dialogs get distinct title ids', () => {
  mountModal();
  mountModal({ title: 'Other' });
  const ids = qa('h2').map((e) => e.id);
  assert.equal(new Set(ids).size, 2);
});

test('focus moves to [data-autofocus] on open and returns to the opener on unmount', async () => {
  const opener = document.createElement('button');
  document.body.appendChild(opener);
  opener.focus();
  const w = mountModal();
  await flush();
  assert.equal(document.activeElement.id, 'second');
  w.unmount();
  assert.equal(document.activeElement, opener);
});

test('Escape, the close button and a backdrop click request close; clicking inside does not', async () => {
  const w = mountModal();
  await flush();
  await key(q('[role="dialog"]'), 'Escape');
  assert.equal(w.emitted('close').length, 1);
  await click(q('button[aria-label="Close"]'));
  assert.equal(w.emitted('close').length, 2);
  q('.pst-backdrop').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(w.emitted('close').length, 3);
  q('.pst-modal-body').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(w.emitted('close').length, 3);
});

test('while busy nothing can close it and the close button is disabled', async () => {
  const w = mountModal({ busy: true });
  await flush();
  assert.equal(q('button[aria-label="Close"]').disabled, true);
  assert.equal(q('[role="dialog"]').getAttribute('aria-busy'), 'true');
  await key(q('[role="dialog"]'), 'Escape');
  q('.pst-backdrop').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(w.emitted('close'), undefined);
});

test('Tab wraps from last to first and Shift+Tab from first to last', async () => {
  mountModal();
  await flush();
  const dialog = q('[role="dialog"]');
  const focusables = qa('button:not([disabled])', dialog);
  const first = focusables[0];
  const last = focusables.at(-1);
  last.focus();
  await key(dialog, 'Tab');
  assert.equal(document.activeElement, first);
  first.focus();
  await key(dialog, 'Tab', { shiftKey: true });
  assert.equal(document.activeElement, last);
});

test('Tab on a dialog without focusable content keeps focus on the dialog', async () => {
  h.mount(PstModal, { props: { title: 'Empty', busy: true }, slots: { default: '<p>text</p>' } });
  await flush();
  const dialog = q('[role="dialog"]');
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  dialog.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
});
