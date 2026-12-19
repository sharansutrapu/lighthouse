import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { admin, signIn, resetSession, byText, wrap, setValue, installRegistry } from './_helpers.js';

installRegistry({});
const { default: ContainerCreateModal } = await import('../../../src/components/ContainerCreateModal.vue');

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetSession();
});

async function open(routes = { 'POST /api/containers/create': { status: 201, body: { id: 'abc' } } }) {
  signIn(admin);
  api = mockApi(routes);
  wrapper = mount(ContainerCreateModal, { attachTo: document.body });
  await flush();
}
const input = (id) => wrap(wrapper.element.querySelector(`#${id}`));
const launch = () => byText(wrapper.element, '.modal-actions button', 'Launch');
const row = (label) => [...wrapper.element.querySelectorAll(`[aria-label="${label}"]`)];
const add = (label) => byText(wrapper.element, 'button', label).trigger('click');
const fillBasics = async () => {
  await input('cc-name').setValue('web');
  await input('cc-image').setValue('nginx');
};
const submit = async () => {
  launch().element.click();
  await flush();
};
const payload = () => api.callsTo('POST', '/api/containers/create')[0].json;
const keydown = (key, init = {}, target = wrapper.element) => {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(event);
  return event;
};

test('removing a port or a volume mapping drops only that row from the payload', async () => {
  await open();
  await fillBasics();
  await add('Add Port Mapping');
  await add('Add Port Mapping');
  setValue(row('Container port')[0], '80');
  setValue(row('Container port')[1], '443');
  setValue(row('Host port')[1], '8443');
  await wrapper.findAll('button[aria-label="Remove port mapping"]')[0].trigger('click');
  assert.equal(row('Container port').length, 1);

  await add('Add Volume Mount');
  await add('Add Volume Mount');
  setValue(row('Host path or named volume')[0], '/srv/a');
  setValue(row('Container mount point')[0], '/a');
  setValue(row('Host path or named volume')[1], 'data');
  setValue(row('Container mount point')[1], '/data');
  await wrapper.findAll('button[aria-label="Remove volume mount"]')[0].trigger('click');
  await submit();
  assert.deepEqual(payload().ports, ['8443:443/tcp']);
  assert.deepEqual(payload().volumes, ['data:/data:rw']);
});

test('emptying the memory and CPU boxes sends 0 (unlimited) instead of an empty value', async () => {
  await open();
  await fillBasics();
  await byText(wrapper.element, '[role="tab"]', 'Limits').trigger('click');
  await input('cc-memory').setValue('256');
  await input('cc-cpu').setValue('512');
  await input('cc-memory').setValue('');
  await input('cc-cpu').setValue('');
  await submit();
  assert.equal(payload().memory_mb, 0);
  assert.equal(payload().cpu_shares, 0);
});

test('a fractional memory limit is rejected on the Limits tab; the CPU rule is separate', async () => {
  await open();
  await fillBasics();
  await byText(wrapper.element, '[role="tab"]', 'Limits').trigger('click');
  await input('cc-memory').setValue('1.5');
  await submit();
  assert.match(wrapper.get('.create-error').text(), /Memory limit must be a whole number/);
  await input('cc-memory').setValue('64');
  await input('cc-cpu').setValue('-3');
  await submit();
  assert.match(wrapper.get('.create-error').text(), /CPU shares must be a whole number/);
  assert.equal(api.callsTo('POST', '/api/containers/create').length, 0);
});

test('Tab handling: other keys are ignored, Shift+Tab from the dialog wraps to the last control and a middle control is left alone', async () => {
  await open();
  const visible = [...wrapper.element.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled])')].filter((el) => el.offsetParent !== null);
  assert.equal(keydown('a').defaultPrevented, false);
  assert.equal(keydown('Enter').defaultPrevented, false);

  visible[2].focus();
  assert.equal(keydown('Tab', {}, visible[2]).defaultPrevented, false);
  assert.equal(keydown('Tab', { shiftKey: true }, visible[2]).defaultPrevented, false);

  const dialog = wrapper.get('[role="dialog"]').element;
  dialog.setAttribute('tabindex', '-1');
  dialog.focus();
  const ev = keydown('Tab', { shiftKey: true }, dialog);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, visible.at(-1));
});

test('Tab with nothing focusable inside the dialog does nothing', async () => {
  await open();
  for (const el of wrapper.element.querySelectorAll('button, input, select, textarea')) el.disabled = true;
  assert.equal(keydown('Tab').defaultPrevented, false);
});

test('Escape closes the dialog but not while a launch is running', async () => {
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  await open({ 'POST /api/containers/create': async () => { await pending; return { status: 201, body: {} }; } });
  await fillBasics();
  launch().element.click();
  await flush(2);
  const blocked = keydown('Escape');
  assert.equal(blocked.defaultPrevented, true);
  assert.equal(wrapper.emitted('close'), undefined, 'Escape is ignored while creating');
  assert.equal(wrapper.get('button[aria-label="Close"]').element.disabled, true);
  release();
  await flush();
  assert.equal(wrapper.emitted('close').length, 1);
});

test('a failure without a JSON body shows the HTTP status and a network failure its own message', async () => {
  await open({ 'POST /api/containers/create': { status: 502, text: 'bad gateway' } });
  await fillBasics();
  await submit();
  assert.match(wrapper.get('.create-error').text(), /Creation failed \(HTTP 502\)/);
  api.restore();
  api = mockApi({ 'POST /api/containers/create': { networkError: true } });
  await submit();
  assert.match(wrapper.get('.create-error').text(), /Network error while creating the container/);
  assert.equal(sharedState.toast.visible, false);
});

test('a double click on Launch posts once', async () => {
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  await open({ 'POST /api/containers/create': async () => { await pending; return { status: 201, body: {} }; } });
  await fillBasics();
  launch().element.click();
  launch().element.click();
  await flush(2);
  assert.equal(api.callsTo('POST', '/api/containers/create').length, 1);
  release();
  await flush();
});
