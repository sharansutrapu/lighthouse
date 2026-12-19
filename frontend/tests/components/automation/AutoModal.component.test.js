import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import AutoModal from '../../../src/features/automation/AutoModal.vue';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, press, settle } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

const body = () => h('div', [h('button', { id: 'first' }, 'First'), h('input', { id: 'middle' }), h('button', { id: 'last' }, 'Last')]);
function open(props = {}, slots = { default: body, footer: () => h('button', { id: 'foot' }, 'Done') }) {
  wrapper = mount(AutoModal, { attachTo: document.body, props: { title: 'Edit thing', ...props }, slots });
  return wrapper;
}
const panel = () => $('[role="dialog"]');

test('AutoModal renders an accessible dialog with the title, body and footer in the body element', async () => {
  open();
  await settle();
  const dialog = panel();
  assert.equal(dialog.getAttribute('aria-modal'), 'true');
  assert.equal($('h2').textContent, 'Edit thing');
  assert.equal(dialog.getAttribute('aria-labelledby'), $('h2').id);
  assert.ok($('.au-modal-body #first'));
  assert.equal($('.au-modal-foot #foot').textContent, 'Done');
  assert.equal(dialog.classList.contains('narrow'), false);
  assert.equal(document.activeElement, dialog, 'focus moves into the dialog');
});

test('AutoModal can be narrow and works without a footer slot', async () => {
  open({ narrow: true }, { default: body });
  await settle();
  assert.ok(panel().classList.contains('narrow'));
  assert.equal($$('.au-modal-foot *').length, 0);
});

test('AutoModal closes with the Close button, Escape and a press on the backdrop only', async () => {
  open();
  await settle();
  $('button[aria-label="Close"]').click();
  assert.equal(wrapper.emitted('close').length, 1);

  press(panel(), 'Escape');
  assert.equal(wrapper.emitted('close').length, 2);

  panel().dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2, 'pressing inside the dialog does not close it');
  $('.au-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 3);

  press(panel(), 'Enter');
  assert.equal(wrapper.emitted('close').length, 3);
});

test('AutoModal stops Escape from reaching outer handlers so only the top dialog closes', async () => {
  open();
  await settle();
  let reached = false;
  document.body.addEventListener('keydown', () => { reached = true; }, { once: true });
  press($('#first'), 'Escape');
  assert.equal(reached, false);
  assert.equal(wrapper.emitted('close').length, 1);
});

test('AutoModal keeps Tab inside: wraps from last to first and from first (or the panel) to last with Shift', async () => {
  open();
  await settle();
  const first = $('button[aria-label="Close"]');
  const last = $('#foot');

  last.focus();
  assert.equal(press(panel(), 'Tab').defaultPrevented, true);
  assert.equal(document.activeElement, first);

  assert.equal(press(panel(), 'Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(document.activeElement, last);

  panel().focus();
  assert.equal(press(panel(), 'Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(document.activeElement, last);

  $('#middle').focus();
  assert.equal(press(panel(), 'Tab').defaultPrevented, false, 'Tab between inner controls is left alone');
  assert.equal(press(panel(), 'Tab', { shiftKey: true }).defaultPrevented, false);
});

test('AutoModal returns focus to the control that opened it', async () => {
  const opener = document.createElement('button');
  document.body.appendChild(opener);
  opener.focus();
  open();
  await settle();
  assert.notEqual(document.activeElement, opener);
  wrapper.unmount();
  wrapper = null;
  assert.equal(document.activeElement, opener);
  opener.remove();
});

test('each AutoModal gets its own title id', async () => {
  open();
  await settle();
  const first = $('h2').id;
  const second = mount(AutoModal, { attachTo: document.body, props: { title: 'Other' }, slots: { default: body } });
  await settle();
  const ids = $$('h2').map((e) => e.id);
  assert.equal(new Set(ids).size, 2);
  assert.ok(ids.includes(first));
  second.unmount();
});
