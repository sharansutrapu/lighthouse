import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import McpConfigModal from '../../../src/components/McpConfigModal.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { flush } from '../../helpers/mockApi.js';
import { resetSession, makeRouter, key } from './_helpers.js';

let wrapper = null;
const clipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard');

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  if (clipboardDescriptor) Object.defineProperty(navigator, 'clipboard', clipboardDescriptor);
  else delete navigator.clipboard;
  resetSession();
});

async function open(props = { modelValue: true }) {
  const router = makeRouter([
    { path: '/', component: { template: '<div />' } },
    { path: '/account', component: { template: '<div />' } },
  ]);
  router.push('/');
  await router.isReady();
  wrapper = mount(McpConfigModal, { props, attachTo: document.body, global: { plugins: [router] } });
  await flush();
  return router;
}

test('renders nothing while closed and the endpoint and snippet when open', async () => {
  await open({ modelValue: false });
  assert.equal(wrapper.find('[role="dialog"]').exists(), false);
  await wrapper.setProps({ modelValue: true });
  const dialog = wrapper.get('[role="dialog"]');
  assert.equal(dialog.attributes('aria-modal'), 'true');
  assert.equal(wrapper.get('.endpoint-display code').text(), 'http://localhost:8000/api/mcp/sse');
  const snippet = JSON.parse(wrapper.get('pre code').text());
  assert.equal(snippet.mcpServers['lighthouse-mcp'].env.AUTH_HEADER, 'Bearer <YOUR_TOKEN>');
  assert.ok(snippet.mcpServers['lighthouse-mcp'].args.includes('http://localhost:8000/api/mcp/sse'));
});

test('focus moves to the close button on open and returns to the trigger on close', async () => {
  const trigger = document.createElement('button');
  document.body.appendChild(trigger);
  trigger.focus();
  await open({ modelValue: false });
  await wrapper.setProps({ modelValue: true });
  await flush();
  assert.equal(document.activeElement, wrapper.get('.close-btn').element);
  await wrapper.setProps({ modelValue: false });
  await flush();
  assert.equal(document.activeElement, trigger);
  trigger.remove();
});

test('close button, Escape and a backdrop click each emit update:modelValue=false; inner clicks do not', async () => {
  await open();
  await wrapper.get('.close-btn').trigger('click');
  assert.deepEqual(wrapper.emitted('update:modelValue').at(-1), [false]);
  const before = wrapper.emitted('update:modelValue').length;
  await wrapper.get('[role="dialog"]').trigger('click');
  assert.equal(wrapper.emitted('update:modelValue').length, before, 'click inside the dialog keeps it open');
  await wrapper.get('.modal-overlay').trigger('click');
  assert.equal(wrapper.emitted('update:modelValue').length, before + 1);
  key(wrapper.get('[role="dialog"]').element, 'Escape');
  assert.equal(wrapper.emitted('update:modelValue').length, before + 2);
});

test('Tab wraps focus between the first and last button', async () => {
  await open();
  const buttons = [...wrapper.element.querySelectorAll('button')];
  const first = buttons[0];
  const last = buttons.at(-1);
  last.focus();
  const tab = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(tab);
  assert.equal(tab.defaultPrevented, true);
  assert.equal(document.activeElement, first);
  const back = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true });
  first.dispatchEvent(back);
  assert.equal(document.activeElement, last);
});

test('copy buttons write to the clipboard and toast success; clipboard failure shows an error toast', async () => {
  const written = [];
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (text) => written.push(text) } });
  await open();
  await wrapper.get('button[aria-label="Copy endpoint URL"]').trigger('click');
  await flush(1);
  assert.deepEqual(written, ['http://localhost:8000/api/mcp/sse']);
  assert.equal(sharedState.toast.type, 'success');
  assert.match(sharedState.toast.message, /Endpoint URL copied/);

  await wrapper.get('button[aria-label="Copy MCP configuration"]').trigger('click');
  await flush(1);
  assert.equal(written[1], wrapper.get('pre code').text());
  assert.match(sharedState.toast.message, /MCP configuration copied/);

  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied'); } } });
  await wrapper.get('button[aria-label="Copy endpoint URL"]').trigger('click');
  await flush(1);
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'Failed to copy to clipboard');
});

test('Manage Access Tokens closes the modal and navigates to the account page', async () => {
  const router = await open();
  const manage = [...wrapper.element.querySelectorAll('button')].find((b) => b.textContent.includes('Manage Access Tokens'));
  manage.click();
  await flush();
  assert.deepEqual(wrapper.emitted('update:modelValue').at(-1), [false]);
  assert.equal(router.currentRoute.value.path, '/account');
});
