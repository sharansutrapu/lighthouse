import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { createRouter, createMemoryHistory, RouterView } from 'vue-router';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import {
  resetSession, signIn, mountView, bodyButton, gate, dialogEl, importView, pressKey, ADMIN,
} from './_helpers.js';
import { holdNextJson } from './_helpers2.js';

const Stacks = await importView('views/Stacks.vue');
const stubs = { FeatureSlot: defineComponent({ name: 'FeatureSlot', props: ['name', 'context'], setup: () => () => h('div', { class: 'slot-stub' }) }) };

const shop = { id: 1, name: 'shop', status: 'running', compose_content: 'services:\n  web:\n    image: nginx\n', env_content: 'A=1', updated_at: '2026-01-02T03:04:05Z' };
const blog = { id: 2, name: 'blog', compose_content: 'x', env_content: '' };

let api;
let wrapper;
const restores = [];

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
});
afterEach(() => {
  resolveConfirm(false);
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  while (restores.length) restores.pop()();
  resetDom();
  resetSession();
});

const routes = (extra = {}) => ({
  'GET /api/stacks': { body: [shop, blog] },
  'GET /api/stacks/:id': { body: { containers: [] } },
  ...extra,
});
async function open(extra = {}, options = {}) {
  api = mockApi(routes(extra));
  ({ wrapper } = await mountView(Stacks, { global: { stubs }, ...options }));
}
const cards = () => wrapper.findAll('.stack-card');
const card = (name) => cards().find((c) => c.find('.stack-name').text() === name);
const toast = () => ({ ...sharedState.toast });
const tick = async (n = 6) => {
  for (let i = 0; i < n; i += 1) await new Promise((r) => setImmediate(r));
};
const openEditor = async (name = 'shop') => {
  await card(name).trigger('click');
  await flush();
};
const compose = () => wrapper.find('textarea[aria-label="docker-compose.yml"]');
const barBtn = (label) => wrapper.find('.bar-actions').findAll('button').find((b) => b.text().includes(label));

test('card footer clicks do not open the editor; the card buttons Stop and Open editor act on that stack', async () => {
  await open({ 'POST /api/stacks/:id/stop': { body: { output: 'stopped' } } });
  await card('shop').find('.stack-card-footer').trigger('click');
  assert.equal(wrapper.find('.stack-studio-editor').exists(), false);

  await card('shop').find('button[aria-label="Stop stack shop"]').trigger('click');
  await flush();
  assert.equal(api.callsTo('POST', '/api/stacks/1/stop').length, 1);
  assert.match(dialogEl().textContent, /Stack STOP Succeeded/);
  pressKey('Escape');
  await flush();

  await card('blog').find('button[aria-label="Open editor for blog"]').trigger('click');
  await flush();
  assert.equal(wrapper.find('.stack-header-info h2').text(), 'blog');
});

test('the editor tabs switch between compose and env and back', async () => {
  await open();
  await openEditor();
  const tabs = wrapper.findAll('[role="tab"]');
  await tabs[1].trigger('click');
  assert.equal(tabs[1].attributes('aria-selected'), 'true');
  assert.equal(wrapper.find('textarea[aria-label=".env"]').element.parentElement.style.display, '');
  await tabs[0].trigger('click');
  assert.equal(tabs[0].attributes('aria-selected'), 'true');
  assert.equal(compose().element.parentElement.style.display, '');
  assert.equal(wrapper.find('textarea[aria-label=".env"]').element.parentElement.style.display, 'none');
});

test('stacks with missing fields render safely: draft status, empty preview and date fallbacks', async () => {
  await open({
    'GET /api/stacks': { body: [{ id: 5, updated_at: 'not-a-date' }, { id: 6, name: 'fresh' }, { id: 7, name: 'long', compose_content: 'y'.repeat(300), updated_at: '2026-01-02T03:04:05Z' }] },
  });
  const all = cards();
  assert.equal(all.length, 3);
  assert.match(all[0].text(), /draft/);
  assert.match(all[0].text(), /Updated —/);
  assert.match(all[1].text(), /Updated just now/);
  assert.equal(all[0].find('.yaml-preview').text(), '');
  assert.ok(all[2].find('.yaml-preview').text().endsWith('…'));
  await wrapper.find('input[type="search"], input[type="text"]').setValue('FRE');
  assert.equal(cards().length, 1, 'a nameless stack never matches and never breaks the search');
  assert.equal(cards()[0].find('.stack-name').text(), 'fresh');
});

test('a non-array stack list is shown as empty; unreadable service payloads leave the list empty', async () => {
  await open({ 'GET /api/stacks': { body: { oops: 1 } } });
  assert.match(wrapper.text(), /No Stacks Created Yet/);
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/stacks/:id': { body: { containers: 'nope' } } });
  await openEditor();
  assert.match(wrapper.find('.stack-services').text(), /No services|noServices|services/i);
  assert.equal(wrapper.findAll('.services-list li').length, 0);
});

test('services: stopped containers get the stopped style and fall back to the container name', async () => {
  await open({ 'GET /api/stacks/:id': { body: { containers: [{ id: 'c9', name: 'shop-db-1', state: 'exited', status: 'Exited (0)' }] } } });
  await openEditor();
  const li = wrapper.get('.services-list li');
  assert.ok(li.get('.status-pill').classes().includes('stopped'));
  assert.equal(li.get('.service-name').text(), 'shop-db-1');
  assert.match(li.text(), /Exited \(0\)/);
});

test('a services lookup that fails on the network or whose body arrives after unmount is ignored', async () => {
  await open({ 'GET /api/stacks/:id': { networkError: true } });
  await openEditor();
  assert.equal(wrapper.findAll('.services-list li').length, 0);
  assert.equal(toast().visible, false);

  wrapper.unmount();
  api.restore();
  api = mockApi(routes({ 'GET /api/stacks/:id': { body: { containers: [{ id: 'c', name: 'n', state: 'running' }] } } }));
  ({ wrapper } = await mountView(Stacks, { global: { stubs } }));
  const held = holdNextJson();
  restores.push(held.restore);
  await card('shop').trigger('click');
  await flush(3);
  wrapper.unmount();
  wrapper = null;
  held.release();
  await flush();
});

test('a stack list body that is parsed after unmount is ignored', async () => {
  const held = holdNextJson();
  restores.push(held.restore);
  api = mockApi(routes());
  ({ wrapper } = await mountView(Stacks, { global: { stubs }, settle: 2 }));
  wrapper.unmount();
  wrapper = null;
  held.release();
  await flush();
});

test('a stack list network failure that lands after unmount does not set an error', async () => {
  const g = gate();
  api = mockApi(routes({ 'GET /api/stacks': () => g.hold({ networkError: true }) }));
  ({ wrapper } = await mountView(Stacks, { global: { stubs }, settle: 1 }));
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});

test('create: a response without a name falls back to the typed name', async () => {
  await open({ 'POST /api/stacks': { status: 201, body: { id: 9 } } });
  await wrapper.find('.page-btn.primary, .btn.btn-primary').trigger('click');
  await flush();
  const input = dialogEl().querySelector('input');
  input.value = 'Fresh_One';
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await flush();
  dialogEl().querySelector('form')?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
  assert.equal(toast().message, 'fresh_one was created.');
});

test('saving: a non-JSON success keeps the previous status; a missing compose is saved as empty', async () => {
  await open({ 'PUT /api/stacks/:id': { text: 'ok' } });
  await openEditor('blog');
  await compose().setValue('');
  await wrapper.find('textarea[aria-label=".env"]').setValue('K=V');
  await barBtn('Save').trigger('click');
  await flush();
  const [put] = api.callsTo('PUT', '/api/stacks/2');
  assert.deepEqual(put.json, { compose_content: '', env_content: 'K=V' });
  assert.equal(toast().message, 'blog was saved.');
  assert.equal(wrapper.find('.status-pill.mini').text(), 'draft');
});

test('saving a stack that was closed meanwhile does not touch the editor state', async () => {
  const g = gate();
  await open({ 'PUT /api/stacks/:id': () => g.hold({ body: { status: 'running', updated_at: '2026-02-02T00:00:00Z' } }) });
  await openEditor('blog');
  await compose().setValue('changed');
  await barBtn('Save').trigger('click');
  await flush(1);
  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  g.release();
  await flush();
  assert.equal(wrapper.find('.stack-studio-editor').exists(), false);
  assert.equal(toast().message, 'blog was saved.');
});

test('validate: an empty file is posted as empty, an unreadable error body uses the generic message', async () => {
  await open({ 'POST /api/stacks/validate': { status: 500, text: 'boom' } });
  await openEditor('blog');
  await compose().setValue('');
  await barBtn('Validate').trigger('click');
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/stacks/validate')[0].json, { compose_content: '' });
  assert.equal(wrapper.find('.validation-banner').classes().includes('bad'), true);
  assert.ok(wrapper.find('.validation-banner pre').text().length > 0);
});

test('validate: a 200 whose payload says invalid is reported as failed with its error', async () => {
  await open({ 'POST /api/stacks/validate': { body: { valid: false, error: 'services.web.image is required' } } });
  await openEditor();
  await barBtn('Validate').trigger('click');
  await flush();
  assert.match(wrapper.find('.validation-banner pre').text(), /services\.web\.image is required/);
});

test('validate: a valid answer without a message shows the default success text', async () => {
  await open({ 'POST /api/stacks/validate': { body: { valid: true } } });
  await openEditor();
  await barBtn('Validate').trigger('click');
  await flush();
  assert.equal(wrapper.find('.validation-banner').classes().includes('ok'), true);
  assert.equal(wrapper.find('.validation-banner pre').exists(), false);
});

test('deploy: non-JSON failures use the generic message and success without output uses the default text', async () => {
  await open({ 'POST /api/stacks/:id/deploy': { status: 500, text: 'plain' } });
  await openEditor();
  await barBtn('Deploy').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /Stack DEPLOY Failed/);
  assert.match(dialogEl().textContent, /Execution failed/);
  pressKey('Escape');
  await flush();

  api.restore();
  api = mockApi(routes({ 'POST /api/stacks/:id/deploy': { text: 'ok' } }));
  await barBtn('Deploy').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /docker compose deploy completed successfully\./);
});

test('deploy: a JSON error without output is shown', async () => {
  await open({ 'POST /api/stacks/:id/deploy': { status: 409, body: { error: 'another deploy is running' } } });
  await openEditor();
  await barBtn('Deploy').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /another deploy is running/);
});

test('an action that finishes or fails after unmount leaves no console update', async () => {
  const g = gate();
  await open({ 'POST /api/stacks/:id/restart': () => g.hold({ body: {} }) });
  await openEditor();
  await barBtn('Restart').trigger('click');
  await flush(2);
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();

  const n = gate();
  api.restore();
  api = mockApi(routes({ 'POST /api/stacks/:id/stop': () => n.hold({ networkError: true }) }));
  ({ wrapper } = await mountView(Stacks, { global: { stubs } }));
  await openEditor();
  await barBtn('Stop').trigger('click');
  await flush(2);
  wrapper.unmount();
  wrapper = null;
  n.release();
  await flush();
});

test('after an action the open stack takes the refreshed status and reloads its services', async () => {
  let status = 'draft';
  await open({
    'GET /api/stacks': () => ({ body: [{ ...shop, status }] }),
    'POST /api/stacks/:id/restart': () => {
      status = 'restarting';
      return { body: { output: 'done' } };
    },
  });
  await openEditor();
  const before = api.callsTo('GET', '/api/stacks/1').length;
  await barBtn('Restart').trigger('click');
  await flush();
  assert.equal(wrapper.find('.status-pill.mini').text(), 'restarting');
  assert.equal(api.callsTo('GET', '/api/stacks/1').length, before + 1);
});

test('a stack that disappeared from the refreshed list keeps the editor status after an action', async () => {
  let gone = false;
  await open({
    'GET /api/stacks': () => ({ body: gone ? [blog] : [shop, blog] }),
    'POST /api/stacks/:id/restart': () => {
      gone = true;
      return { body: { output: 'ok', status: 'running' } };
    },
  });
  await openEditor();
  await barBtn('Restart').trigger('click');
  await flush();
  assert.equal(wrapper.find('.status-pill.mini').text(), 'running');
});

test('delete: non-JSON failures use the generic message; a different open stack is closed with the deletion', async () => {
  await open({ 'DELETE /api/stacks/:id': { status: 500, text: 'x' } });
  await card('blog').find('button[aria-label="Delete stack blog"]').trigger('click');
  await flush();
  bodyButton('Delete').click();
  await flush();
  assert.equal(toast().message, 'Failed to delete stack.');
  assert.ok(dialogEl());

  api.restore();
  api = mockApi(routes({ 'DELETE /api/stacks/:id': { body: {} } }));
  card('blog').element.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(wrapper.find('.stack-header-info h2').text(), 'blog');
  bodyButton('Delete').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/stacks/2').length, 1);
  assert.equal(wrapper.find('.stack-studio-editor').exists(), false, 'the editor of the deleted stack is closed');
});

test('delete failure with only a JSON error and no output shows that error', async () => {
  await open({ 'DELETE /api/stacks/:id': { status: 409, body: { error: 'stack is in use' } } });
  await card('shop').find('button[aria-label="Delete stack shop"]').trigger('click');
  await flush();
  bodyButton('Delete').click();
  await flush();
  assert.equal(toast().message, 'stack is in use');
});

test('beforeunload is ignored while no editor is open', async () => {
  await open();
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  assert.equal(event.defaultPrevented, false);
});

test('leaving the page with a clean editor needs no confirmation', async () => {
  api = mockApi(routes());
  const hostRouter = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/stacks', component: Stacks },
      { path: '/other', component: { template: '<div class="other-page">other</div>' } },
    ],
  });
  hostRouter.push('/stacks');
  await hostRouter.isReady();
  wrapper = mount({ components: { RouterView }, template: '<RouterView />' }, { attachTo: document.body, global: { plugins: [hostRouter], stubs } });
  await flush();
  await wrapper.find('.stack-card').trigger('click');
  await flush();
  await hostRouter.push('/other');
  assert.equal(hostRouter.currentRoute.value.path, '/other');
  assert.equal(confirmState.open, false);
});

test('delete failure with command output but no error text still names the failure', async () => {
  await open({ 'DELETE /api/stacks/:id': { status: 500, body: { output: 'network busy' } } });
  await card('shop').find('button[aria-label="Delete stack shop"]').trigger('click');
  await flush();
  bodyButton('Delete').click();
  await flush();
  assert.equal(toast().message, 'Delete failed\nnetwork busy');
});