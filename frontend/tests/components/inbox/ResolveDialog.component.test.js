import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ResolveDialog from '../../../src/features/inbox/ResolveDialog.vue';
import { flush, resetState, setValue } from './_helpers.js';

let wrapper;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetState();
});

const $ = (selector) => document.body.querySelector(selector);
const button = (label) => [...document.body.querySelectorAll('button')].find((b) => b.textContent.trim() === label);

async function mountDialog(item = { id: 4, title: 'Disk almost full' }) {
  wrapper = mount(ResolveDialog, { props: { item }, attachTo: document.body });
  await flush();
}

test('shows the item title, the explanation and a note box with the textarea focused', async () => {
  await mountDialog();
  assert.equal($('h2').textContent, 'Resolve this item');
  assert.match($('[role="dialog"]').textContent, /Disk almost full/);
  assert.match($('[role="dialog"]').textContent, /it will come back by itself/);
  const note = $('textarea');
  assert.equal(note.maxLength, 500);
  assert.equal(document.activeElement, note);
  assert.equal(document.querySelector(`label[for="${note.id}"]`) !== null, true, 'the note has a label');
});

test('Resolve confirms with the trimmed note', async () => {
  await mountDialog();
  setValue($('textarea'), '  restarted the job \n');
  await flush();
  button('Resolve').click();
  assert.deepEqual(wrapper.emitted('confirm'), [['restarted the job']]);
  assert.equal(wrapper.emitted('close'), undefined);
});

test('Resolve without a note confirms with an empty string', async () => {
  await mountDialog();
  button('Resolve').click();
  assert.deepEqual(wrapper.emitted('confirm'), [['']]);
});

test('Cancel and Escape close without confirming', async () => {
  await mountDialog();
  setValue($('textarea'), 'typed but abandoned');
  button('Cancel').click();
  assert.equal(wrapper.emitted('close').length, 1);
  $('[role="dialog"]').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2);
  assert.equal(wrapper.emitted('confirm'), undefined);
});

test('a click on the backdrop closes the dialog', async () => {
  await mountDialog();
  $('.inbox-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 1);
});
