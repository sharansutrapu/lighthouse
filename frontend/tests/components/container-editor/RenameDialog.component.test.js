import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import RenameDialog from '../../../src/features/container-editor/RenameDialog.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, button, setValue, text, signIn, signOut, byLabel, gate, waitFor } from './_helpers.js';

const container = { id: 'c 1', name: 'web' };

let api;
let wrapper;

function setup(route = { body: { status: 'applied', result: { message: 'renamed' } } }) {
  signIn();
  api = mockApi({ 'POST /api/containers/:id/rename': route });
  wrapper = mount(RenameDialog, { attachTo: document.body, props: { container } });
}

const nameInput = () => byLabel('New name');
const submit = () => $('#ce-rename-form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
const rename = () => button('Rename');

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('RenameDialog starts with the current name and nothing to submit', async () => {
  setup();
  await flush();
  assert.equal($('h2').textContent, 'Rename web');
  assert.equal(nameInput().value, 'web');
  assert.equal(rename().disabled, true, 'unchanged name cannot be submitted');
  assert.equal($('.ce-error'), null, 'and is not reported as an error');
  assert.match(text(), /renamed in place, not restarted or recreated/);
  assert.match($('code').textContent, /^web$/);
  submit();
  await flush();
  assert.equal(api.calls.length, 0);
});

test('RenameDialog validates the new name and enables Rename only for a valid, different name', async () => {
  setup();
  await flush();
  const invalid = [['', /A name is required\./], ['x', /Use letters, digits/], ['bad name', /Use letters, digits/], ['_lead', /Use letters, digits/], ['y'.repeat(129), /at most 128/]];
  for (const [value, message] of invalid) {
    setValue(nameInput(), value);
    await flush();
    assert.match($('.ce-error').textContent, message);
    assert.equal(nameInput().getAttribute('aria-invalid'), 'true');
    assert.equal(rename().disabled, true);
  }
  submit();
  await flush();
  assert.equal(api.calls.length, 0);

  setValue(nameInput(), 'web-2');
  await flush();
  assert.equal($('.ce-error'), null);
  assert.equal(rename().disabled, false);

  setValue(nameInput(), '  web  ');
  await flush();
  assert.equal(rename().disabled, true, 'whitespace around the same name is still unchanged');
});

test('RenameDialog posts the trimmed name to the container rename endpoint', async () => {
  setup();
  await flush();
  setValue(nameInput(), '  web-renamed ');
  await flush();
  rename().click();
  await flush();
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].method, 'POST');
  assert.equal(api.calls[0].path, '/api/containers/c%201/rename');
  assert.deepEqual(api.calls[0].json, { name: 'web-renamed' });
  assert.equal($('h2').textContent, 'Rename container');
  assert.equal($('.ce-result-head .badge').textContent, 'done');
});

test('RenameDialog emits renamed with the new name however the finished dialog is dismissed', async () => {
  for (const dismiss of [
    () => button('Done').click(),
    () => $('[aria-label="Close dialog"]').click(),
    () => document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })),
  ]) {
    setup();
    await flush();
    setValue(nameInput(), ' web-new ');
    await flush();
    rename().click();
    await flush();
    dismiss();
    assert.deepEqual(wrapper.emitted('renamed'), [['web-new']]);
    assert.equal(wrapper.emitted('close'), undefined);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('RenameDialog Cancel, close and Escape on the form just close', async () => {
  setup();
  await flush();
  button('Cancel').click();
  $('[aria-label="Close dialog"]').click();
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 3);
  assert.equal(wrapper.emitted('renamed'), undefined);
  assert.equal(api.calls.length, 0);
});

test('RenameDialog shows server refusals and does not claim the rename happened', async () => {
  const cases = [
    [{ status: 409, body: { error: 'name already in use' } }, /name already in use/],
    [{ status: 400, body: { error: 'invalid container name' } }, /invalid container name/],
    [{ status: 403, body: { status: 'denied', error: 'You may not rename this container' } }, /You may not rename this container/],
    [{ status: 401, body: { error: 'Authentication required' } }, /Authentication required/],
    [{ networkError: true }, /The server is unreachable\./],
  ];
  for (const [route, message] of cases) {
    setup(route);
    await flush();
    setValue(nameInput(), 'other-name');
    await flush();
    rename().click();
    await flush();
    assert.match(text(), message);
    assert.match($('.ce-result-head .badge').textContent, /failed|not allowed/);
    button('Back').click();
    assert.equal(wrapper.emitted('close').length, 1);
    assert.equal(wrapper.emitted('renamed'), undefined, 'a failed rename is never reported as renamed');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('RenameDialog sends a single request on a double submit and blocks dismissal while running', async () => {
  const reply = gate();
  setup(async () => { await reply.promise; return { body: { status: 'applied' } }; });
  await flush();
  setValue(nameInput(), 'web-2');
  await flush();
  submit();
  submit();
  await flush(2);
  assert.ok($('[aria-label="Working"]'));
  assert.match(text(), /Renaming…/);
  assert.equal($('[aria-label="Close dialog"]').disabled, true);
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  reply.release();
  await waitFor(() => !$('[aria-label="Working"]'), { label: 'rename finished' });
  assert.equal(api.calls.length, 1);
});
