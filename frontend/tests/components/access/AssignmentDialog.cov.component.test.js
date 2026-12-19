import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import AssignmentDialog from '../../../src/features/access/AssignmentDialog.vue';
import AccessModal from '../../../src/features/access/AccessModal.vue';
import { buttonByText, flush, resetState, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const $ = (selector) => document.body.querySelector(selector);
const dialog = () => $('[role="dialog"]');

async function mountDialog(props = { name: 'web-1' }) {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(AssignmentDialog, { props, attachTo: document.body });
  await flush();
}

test('null project and team lists leave only the default choices', async () => {
  api = mockApi({
    'GET /api/resources/ownership': { body: { ownership: null } },
    'GET /api/projects': { text: 'null' },
    'GET /api/admin/teams': { text: 'null' },
  });
  await mountDialog();
  assert.equal($('#ad-project').options.length, 1);
  assert.equal($('#ad-team').options.length, 1);
  assert.equal(dialog().querySelector('[role="alert"]'), null);
  assert.doesNotMatch(dialog().textContent, /Right now/);
  assert.equal(buttonByText(dialog(), 'Remove override'), undefined);
});

test('Escape and Cancel both ask the parent to close the dialog', async () => {
  api = mockApi({
    'GET /api/resources/ownership': { body: { ownership: null } },
    'GET /api/projects': { body: { projects: [] } },
    'GET /api/admin/teams': { body: [] },
  });
  await mountDialog();
  dialog().dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(wrapper.emitted('close').length, 1);
  buttonByText(dialog(), 'Cancel').click();
  await flush();
  assert.equal(wrapper.emitted('close').length, 2);
});

test('keys other than Escape and Tab are left alone by the dialog frame', async () => {
  wrapper = mount(AccessModal, { props: { title: 'Plain' }, slots: { default: '<button id="only">Only</button>' }, attachTo: document.body });
  await flush();
  const letter = new KeyboardEvent('keydown', { key: 'a', bubbles: true, cancelable: true });
  dialog().dispatchEvent(letter);
  assert.equal(letter.defaultPrevented, false);
  assert.equal(wrapper.emitted('close'), undefined);
});

test('Tab inside a dialog without any focusable control is swallowed', async () => {
  wrapper = mount(AccessModal, { props: { title: 'Empty' }, slots: { default: '<p>No controls</p>' }, attachTo: document.body });
  await flush();
  const tab = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  dialog().dispatchEvent(tab);
  assert.equal(tab.defaultPrevented, true);
});

test('Shift+Tab on the first control wraps to the last and Tab on the last wraps to the first', async () => {
  wrapper = mount(AccessModal, { props: { title: 'Two' }, slots: { default: '<button id="a">A</button><button id="b">B</button>' }, attachTo: document.body });
  await flush();
  const first = $('#a');
  const last = $('#b');
  first.focus();
  const back = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true });
  first.dispatchEvent(back);
  assert.equal(document.activeElement, last);
  const forward = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(forward);
  assert.equal(document.activeElement, first);
  const middle = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  first.dispatchEvent(middle);
  assert.equal(middle.defaultPrevented, false, 'Tab on a control that is not last moves on normally');
});
