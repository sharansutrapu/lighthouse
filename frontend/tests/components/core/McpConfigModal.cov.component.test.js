import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import McpConfigModal from '../../../src/components/McpConfigModal.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetSession, makeRouter } from './_helpers.js';

let wrapper = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetSession();
});

async function open(props = { modelValue: true }) {
  const router = makeRouter([{ path: '/', component: { template: '<div />' } }]);
  router.push('/');
  await router.isReady();
  wrapper = mount(McpConfigModal, { props, attachTo: document.body, global: { plugins: [router] } });
  await flush();
}

test('Tab with every button disabled is left to the browser', async () => {
  await open();
  for (const b of wrapper.element.querySelectorAll('button')) b.disabled = true;
  const event = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  wrapper.get('[role="dialog"]').element.dispatchEvent(event);
  assert.equal(event.defaultPrevented, false);
});

test('without a window the endpoint is empty instead of crashing', async () => {
  await open({ modelValue: false });
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
  Object.defineProperty(globalThis, 'window', { configurable: true, writable: true, value: undefined });
  try {
    await wrapper.setProps({ modelValue: true });
    assert.equal(wrapper.get('.endpoint-display code').text(), '/api/mcp/sse');
  } finally {
    Object.defineProperty(globalThis, 'window', descriptor);
  }
});
