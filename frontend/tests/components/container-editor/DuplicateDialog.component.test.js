import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import DuplicateDialog from '../../../src/features/container-editor/DuplicateDialog.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, button, setValue, text, signIn, signOut, byLabel, gate, waitFor } from './_helpers.js';

const container = { id: 'c1', name: 'web' };
const serverSpec = { image: 'nginx', name: 'web', ports: [{ container_port: 80, host_port: 8080, protocol: 'tcp' }], publish_all_ports: true, env: [{ key: 'A', value: '1' }] };

let api;
let wrapper;

function setup({ routes = {}, props = {} } = {}) {
  signIn();
  api = mockApi({
    'GET /api/containers/:id/spec': { body: { spec: serverSpec, editable: true } },
    'POST /api/containers/:id/duplicate': { body: { status: 'applied', result: { message: 'copied', data: { id: 'newid0123456789' } } } },
    ...routes,
  });
  wrapper = mount(DuplicateDialog, { attachTo: document.body, props: { container, ...props } });
  return wrapper;
}

const nameInput = () => byLabel('Name of the copy');
const form = () => $('#ce-duplicate-form');
const submit = () => form().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
const create = () => button('Create copy');

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('DuplicateDialog proposes a name for the copy and explains what is copied', async () => {
  setup();
  await flush();
  assert.equal($('h2').textContent, 'Duplicate web');
  assert.equal(nameInput().value, 'web-copy');
  assert.match(text(), /Creates a copy of web with the same image/);
  assert.match(text(), /shares the original's volumes/);
  assert.doesNotMatch(text(), /changes currently in the editor/);
  assert.ok($('.ce-check input'), 'port option offered');
  assert.equal(create().disabled, false);
  assert.equal(api.calls.length, 0, 'nothing is requested until the user submits');
});

test('DuplicateDialog truncates an over-long default name to the 128 character limit', async () => {
  setup({ props: { container: { id: 'c1', name: 'x'.repeat(200) } } });
  await flush();
  assert.equal(nameInput().value.length, 128);
});

test('DuplicateDialog validates the name: invalid names show a message and disable Create', async () => {
  setup();
  await flush();
  const cases = [
    ['', /A name is required\./],
    ['   ', /A name is required\./],
    ['a', /Use letters, digits/],
    ['-bad', /Use letters, digits/],
    ['has space', /Use letters, digits/],
    ['x'.repeat(129), /at most 128 characters/],
  ];
  for (const [value, message] of cases) {
    setValue(nameInput(), value);
    await flush();
    assert.match($('.ce-error').textContent, message, JSON.stringify(value.slice(0, 10)));
    assert.equal(nameInput().getAttribute('aria-invalid'), 'true');
    assert.equal(create().disabled, true);
  }
  api.calls.length = 0;
  submit();
  await flush();
  assert.equal(api.calls.length, 0, 'an invalid name never reaches the server');

  for (const ok of ['ab', 'web_2.copy-1', 'Web']) {
    setValue(nameInput(), ok);
    await flush();
    assert.equal($('.ce-error'), null, ok);
    assert.equal(create().disabled, false, ok);
  }
});

test('DuplicateDialog copies the server spec without host ports, by default not started', async () => {
  setup();
  await flush();
  setValue(nameInput(), '  web-two  ');
  await flush();
  create().click();
  await flush();

  assert.deepEqual(api.calls.map((c) => `${c.method} ${c.path}`), ['GET /api/containers/c1/spec', 'POST /api/containers/c1/duplicate']);
  assert.deepEqual(api.calls[1].json, { name: 'web-two', spec: { ...serverSpec, ports: [], publish_all_ports: false } });
  assert.equal(api.calls[1].headers['content-type'], 'application/json');
});

test('DuplicateDialog can keep the original ports and start the copy', async () => {
  setup();
  await flush();
  const [dropPorts, start] = [...document.querySelectorAll('.ce-check input')];
  setValue(dropPorts, false);
  setValue(start, true);
  await flush();
  submit();
  await flush();
  assert.deepEqual(api.callsTo('GET', '/api/containers/c1/spec'), [], 'the spec is not fetched when ports are kept');
  assert.deepEqual(api.callsTo('POST', '/api/containers/c1/duplicate')[0].json, { name: 'web-copy', start: true });
});

test('DuplicateDialog copies the edited spec when opened from the editor and hides the port option', async () => {
  const edited = { image: 'nginx:2', name: 'web', ports: [{ container_port: 81, protocol: 'tcp' }] };
  setup({ props: { spec: edited } });
  await flush();
  assert.match(text(), /copy is created with the changes currently in the editor/);
  assert.equal(document.querySelectorAll('.ce-check input').length, 1, 'only the start option remains');
  create().click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/containers/c1/spec').length, 0);
  assert.deepEqual(api.callsTo('POST', '/api/containers/c1/duplicate')[0].json, { name: 'web-copy', spec: edited });
});

test('DuplicateDialog shows the new container and emits created with the result', async () => {
  setup();
  await flush();
  create().click();
  await flush();
  assert.equal($('h2').textContent, 'Duplicate container');
  assert.equal($('.ce-result-head .badge').textContent, 'done');
  assert.match(text(), /newid0123456/);
  assert.equal(button('Close') !== undefined, true);
  button('Open the copy').click();
  assert.equal(wrapper.emitted('created').length, 1);
  assert.equal(wrapper.emitted('created')[0][0].newId, 'newid0123456789');
  assert.equal(wrapper.emitted('close'), undefined);
});

test('DuplicateDialog has no "Open the copy" button when the server returned no id', async () => {
  setup({ routes: { 'POST /api/containers/:id/duplicate': { body: { status: 'applied' } } } });
  await flush();
  create().click();
  await flush();
  assert.equal(button('Open the copy'), undefined);
  button('Close').click();
  assert.equal(wrapper.emitted('close').length, 1);
});

test('DuplicateDialog reports server refusals: 409 name taken, 400, 403, 401 and network failure', async () => {
  const cases = [
    [{ status: 409, body: { error: 'container name "web-copy" is already in use' } }, /already in use/],
    [{ status: 400, body: { error: 'invalid spec' } }, /invalid spec/],
    [{ status: 403, body: { status: 'denied', error: 'Only administrators may duplicate' } }, /Only administrators may duplicate/],
    [{ status: 401, body: { error: 'Authentication required' } }, /Authentication required/],
    [{ networkError: true }, /The server is unreachable\./],
  ];
  for (const [route, message] of cases) {
    setup({ routes: { 'POST /api/containers/:id/duplicate': route } });
    await flush();
    create().click();
    await flush();
    assert.match(text(), message);
    assert.match($('.ce-result-head .badge').textContent, /failed|not allowed/);
    assert.equal(button('Open the copy'), undefined);
    assert.equal($('[aria-label="Working"]'), null);
    button('Back').click();
    assert.equal(wrapper.emitted('close').length, 1);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('DuplicateDialog stops with the error when the original spec cannot be loaded and creates nothing', async () => {
  setup({ routes: { 'GET /api/containers/:id/spec': { status: 404, body: { error: 'container not found' } } } });
  await flush();
  create().click();
  await flush();
  assert.match(text(), /container not found/);
  assert.equal(api.callsTo('POST', '/api/containers/c1/duplicate').length, 0);
});

test('DuplicateDialog sends one request when submitted twice and cannot be closed while running', async () => {
  const reply = gate();
  setup({ routes: { 'POST /api/containers/:id/duplicate': async () => { await reply.promise; return { body: { status: 'applied' } }; } } });
  await flush();
  submit();
  submit();
  create()?.click();
  await flush(2);
  assert.ok($('[aria-label="Working"]'));
  assert.match(text(), /Creating the copy…/);
  assert.equal($('[aria-label="Close dialog"]').disabled, true);
  $('.ce-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  reply.release();
  await waitFor(() => $('h2')?.textContent === 'Duplicate container' && !$('[aria-label="Working"]'), { label: 'dialog idle again' });
  assert.equal(api.callsTo('POST', '/api/containers/c1/duplicate').length, 1);
  assert.equal($('h2').textContent, 'Duplicate container');
});

test('DuplicateDialog Cancel and Escape close without sending anything', async () => {
  setup();
  await flush();
  button('Cancel').click();
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2);
  assert.equal(api.calls.length, 0);
});
