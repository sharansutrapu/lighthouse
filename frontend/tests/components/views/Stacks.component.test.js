import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h } from 'vue';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory, RouterView } from 'vue-router';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import {
  resetSession, signIn, mountView, text, findButton, bodyButton, gate, dialogEl, setEl, submitEl, pressKey, importView, ADMIN, VIEWER,
} from './_helpers.js';

const Stacks = await importView('views/Stacks.vue');

const SlotStub = defineComponent({
  name: 'FeatureSlot',
  props: ['name', 'context'],
  setup(props) {
    return () => h('div', { class: 'slot-stub', 'data-slot': props.name, 'data-explanation': JSON.stringify(props.context?.explanation ?? null) });
  },
});
const stubs = { FeatureSlot: SlotStub };

const shop = { id: 1, name: 'shop', status: 'running', compose_content: 'services:\n  web:\n    image: nginx\n', env_content: 'A=1', updated_at: '2026-01-02T03:04:05Z', service_count: 2, running_count: 1 };
const blog = { id: 2, name: 'blog', compose_content: 'x'.repeat(200), env_content: '' };

let api;
let wrapper;
let router;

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
  resetDom();
  resetSession();
});

const routes = (extra = {}) => ({
  'GET /api/stacks': { body: [shop, blog] },
  'GET /api/stacks/:id': { body: { containers: [{ id: 'c1', name: 'shop-web-1', service: 'web', state: 'running', status: 'Up 2 hours' }] } },
  ...extra,
});
async function open(extra = {}, options = {}) {
  api = mockApi(routes(extra));
  ({ wrapper, router } = await mountView(Stacks, { global: { stubs }, ...options }));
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
const envArea = () => wrapper.find('textarea[aria-label=".env"]');
const barBtn = (label) => wrapper.find('.bar-actions').findAll('button').find((b) => b.text().includes(label));
const execModal = () => dialogEl();

test('lists stacks with status, preview, env badge and running counts', async () => {
  await open();
  assert.match(text(wrapper), /2 Stacks/);
  assert.equal(cards().length, 2);
  const shopText = card('shop').text();
  assert.match(shopText, /running/);
  assert.match(shopText, /\.env configured/);
  assert.match(shopText, /1\/2 running/);
  assert.match(shopText, /Updated/);
  assert.match(card('blog').text(), /draft/);
  assert.match(card('blog').text(), /just now/);
  assert.equal(card('blog').find('.yaml-preview').text(), `${'x'.repeat(180)}…`);
  assert.doesNotMatch(card('blog').text(), /\.env configured/);
  assert.match(api.callsTo('GET', '/api/stacks')[0].headers.authorization, /^Bearer /);
});

test('shows a spinner, empty state, errors with retry, and search results', async () => {
  const g = gate();
  await open({ 'GET /api/stacks': () => g.hold({ body: [] }) }, { settle: 2, global: { stubs } });
  assert.ok(wrapper.find('[role="status"]').exists());
  g.release();
  await flush();
  assert.match(text(wrapper), /No Stacks Created Yet/);
  assert.ok(findButton(wrapper, 'Create Your First Stack'));

  wrapper.unmount();
  api.restore();
  let fail = true;
  await open({ 'GET /api/stacks': () => (fail ? { status: 500, body: { error: 'store offline' } } : { body: [shop] }) });
  assert.match(wrapper.find('[role="alert"]').text(), /Could not load stacks.*store offline/);
  fail = false;
  await findButton(wrapper, 'Retry').trigger('click');
  await flush();
  assert.equal(cards().length, 1);

  await wrapper.find('input[aria-label="Search stacks"]').setValue('zzz');
  assert.match(text(wrapper), /No matching stacks.*"zzz"/);
  await wrapper.find('input[aria-label="Search stacks"]').setValue('SHO');
  assert.equal(cards().length, 1);
});

test('load failures with unreadable bodies or no network are explained', async () => {
  await open({ 'GET /api/stacks': { status: 502, text: 'bad gateway' } });
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to load stacks \(HTTP 502\)\./);
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/stacks': { networkError: true } });
  assert.match(wrapper.find('[role="alert"]').text(), /The server could not be reached\./);
});

test('controls follow permissions: viewers see none, flagged users see only theirs', async () => {
  signIn(VIEWER);
  await open();
  assert.equal(findButton(wrapper, 'New Stack'), undefined);
  assert.equal(card('shop').find('button[aria-label^="Deploy"]').exists(), false);
  assert.equal(card('shop').find('button[aria-label^="Stop"]').exists(), false);
  assert.equal(card('shop').find('button[aria-label^="Delete"]').exists(), false);
  assert.ok(card('shop').find('button[aria-label^="Open editor"]').exists());

  wrapper.unmount();
  api.restore();
  signIn({ ...VIEWER, can_create_deployments: true, can_delete_deployments: true, can_stop: true });
  sharedState.envStopPermission = true;
  await open();
  assert.ok(findButton(wrapper, 'New Stack'));
  assert.ok(card('shop').find('button[aria-label^="Deploy"]').exists());
  assert.ok(card('shop').find('button[aria-label^="Stop"]').exists());
  assert.ok(card('shop').find('button[aria-label^="Delete"]').exists());

  wrapper.unmount();
  api.restore();
  sharedState.envStopPermission = false;
  await open();
  assert.equal(card('shop').find('button[aria-label^="Stop"]').exists(), false, 'the server-wide switch also has to allow stopping');
});

test('Enter and Space on a card open the editor', async () => {
  await open();
  await card('shop').trigger('keydown', { key: 'Enter' });
  await flush();
  assert.equal(wrapper.find('.stack-header-info h2').text(), 'shop');
  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  await card('blog').trigger('keydown', { key: ' ' });
  assert.equal(wrapper.find('.stack-header-info h2').text(), 'blog');
});

test('create: the name is validated, lower-cased and posted with the template', async () => {
  await open({ 'POST /api/stacks': (req) => ({ status: 201, body: { id: 9, name: req.json.name, compose_content: req.json.compose_content, env_content: '' } }) });
  await findButton(wrapper, 'New Stack').trigger('click');
  assert.ok(dialogEl());
  const submit = () => dialogEl().querySelector('button[type="submit"]');
  assert.equal(submit().disabled, true, 'disabled while the name is empty');
  setEl('stack-name', '   ');
  await flush();
  assert.equal(submit().disabled, true, 'whitespace does not count');

  setEl('stack-name', 'Bad Name!');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Name must be 1-64 lowercase letters, digits/);
  assert.equal(api.callsTo('POST', '/api/stacks').length, 0);

  setEl('stack-name', '-leading-dash');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.ok(dialogEl().querySelector('[role="alert"]'));

  setEl('stack-name', ' My_App-1 ');
  setEl('stack-compose', 'services: {web: {image: nginx}}');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  const [post] = api.callsTo('POST', '/api/stacks');
  assert.deepEqual(post.json, { name: 'my_app-1', compose_content: 'services: {web: {image: nginx}}', env_content: '' });
  assert.equal(dialogEl(), null);
  assert.equal(toast().title, 'Stack created');
  assert.equal(api.callsTo('GET', '/api/stacks').length, 2);
  assert.equal(wrapper.find('.stack-header-info h2').text(), 'my_app-1', 'the new stack opens in the editor');
});

test('create: server validation errors (409/400/403) and network failures are shown inline', async () => {
  await open({ 'POST /api/stacks': { status: 409, body: { error: 'A stack named shop already exists' } } });
  await findButton(wrapper, 'New Stack').trigger('click');
  setEl('stack-name', 'shop');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /already exists/);
  assert.equal(document.getElementById('stack-name').value, 'shop');

  api.restore();
  api = mockApi(routes({ 'POST /api/stacks': { status: 403, body: { error: 'You may not create stacks' } } }));
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /may not create stacks/);

  api.restore();
  api = mockApi(routes({ 'POST /api/stacks': { networkError: true } }));
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /The server could not be reached/);
});

test('create: double submit is prevented and the dialog stays open while creating; dismissals work otherwise', async () => {
  const g = gate();
  await open({ 'POST /api/stacks': () => g.hold({ status: 201, body: { id: 5, name: 'slow', compose_content: '', env_content: '' } }) });
  await findButton(wrapper, 'New Stack').trigger('click');
  setEl('stack-name', 'slow');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  submitEl(dialogEl().querySelector('form'));
  await flush(2);
  assert.equal(api.callsTo('POST', '/api/stacks').length, 1);
  assert.match(bodyButton(/Creating/).textContent, /Creating\.\.\./);
  assert.equal(bodyButton('Cancel').disabled, true);
  pressKey('Escape');
  await flush();
  assert.ok(dialogEl());
  g.release();
  await flush();
  assert.equal(dialogEl(), null);
});

test('the create dialog closes with Cancel, close button, Escape and the backdrop', async () => {
  await open();
  for (const dismiss of [
    () => bodyButton('Cancel').click(),
    () => dialogEl().querySelector('.close-btn').click(),
    () => pressKey('Escape'),
    () => document.body.querySelector('.modal-overlay').click(),
  ]) {
    await findButton(wrapper, 'New Stack').trigger('click');
    assert.ok(dialogEl());
    dismiss();
    await flush();
    assert.equal(dialogEl(), null);
  }
  assert.equal(api.callsTo('POST', '/api/stacks').length, 0);
});

test('the editor shows the compose file, env tab and live services', async () => {
  await open();
  await openEditor();
  assert.equal(compose().element.value, shop.compose_content);
  assert.equal(envArea().element.value, 'A=1');
  assert.equal(compose().element.parentElement.style.display, '');
  await wrapper.findAll('[role="tab"]')[1].trigger('click');
  assert.equal(envArea().element.parentElement.style.display, '');
  assert.equal(compose().element.parentElement.style.display, 'none');
  assert.equal(wrapper.findAll('[role="tab"]')[1].attributes('aria-selected'), 'true');
  assert.match(wrapper.find('.services-list').text(), /web.*shop-web-1.*Up 2 hours/);
  assert.equal(api.callsTo('GET', '/api/stacks/1').length, 1);
  assert.deepEqual(wrapper.findAll('.slot-stub').map((s) => s.attributes('data-slot')), ['stack-detail']);
});

test('the services list handles loading, empty and failed lookups', async () => {
  const g = gate();
  await open({ 'GET /api/stacks/:id': () => g.hold({ body: { containers: [] } }) });
  await card('shop').trigger('click');
  await flush(2);
  assert.match(wrapper.find('.stack-services').text(), /Loading\.\.\./);
  g.release();
  await flush();
  assert.match(wrapper.find('.stack-services').text(), /No running containers for this stack\./);

  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  api.restore();
  api = mockApi(routes({ 'GET /api/stacks/:id': { status: 404, body: {} } }));
  await openEditor();
  assert.match(wrapper.find('.stack-services').text(), /No running containers/);
});

test('editing marks the stack dirty; Save is disabled until then and PUTs both files', async () => {
  await open({ 'PUT /api/stacks/:id': { body: { status: 'stopped', updated_at: '2026-02-02T00:00:00Z' } } });
  await openEditor();
  assert.equal(wrapper.find('.unsaved-badge').exists(), false);
  assert.notEqual(barBtn('Save').attributes('disabled'), undefined);
  await compose().setValue('services: {}\n');
  await envArea().setValue('B=2');
  assert.match(wrapper.find('.unsaved-badge').text(), /Unsaved changes/);
  assert.equal(barBtn('Save').attributes('disabled'), undefined);
  assert.match(barBtn('Deploy').text(), /Save & Deploy/);
  await barBtn('Save').trigger('click');
  await flush();
  const [put] = api.callsTo('PUT', '/api/stacks/1');
  assert.deepEqual(put.json, { compose_content: 'services: {}\n', env_content: 'B=2' });
  assert.equal(toast().title, 'Stack saved');
  assert.equal(wrapper.find('.unsaved-badge').exists(), false);
  assert.match(wrapper.find('.stack-header-info').text(), /stopped/);
  assert.match(barBtn('Deploy').text(), /Deploy Stack/);
});

test('saving failures (400/403/network) are toasted and keep the stack dirty', async () => {
  await open({ 'PUT /api/stacks/:id': { status: 400, body: { error: 'compose is not valid YAML' } } });
  await openEditor();
  await compose().setValue('oops');
  await barBtn('Save').trigger('click');
  await flush();
  assert.equal(toast().title, 'Save failed');
  assert.equal(toast().message, 'compose is not valid YAML');
  assert.ok(wrapper.find('.unsaved-badge').exists());

  api.restore();
  api = mockApi(routes({ 'PUT /api/stacks/:id': { networkError: true } }));
  await barBtn('Save').trigger('click');
  await flush();
  assert.equal(toast().message, 'The server could not be reached.');
});

test('saving is guarded against double clicks and disables other actions', async () => {
  const g = gate();
  await open({ 'PUT /api/stacks/:id': () => g.hold({ body: {} }) });
  await openEditor();
  await compose().setValue('changed');
  const save = barBtn('Save').element;
  save.click();
  save.click();
  await flush(2);
  assert.equal(api.callsTo('PUT', '/api/stacks/1').length, 1);
  assert.match(barBtn('Saving...').text(), /Saving\.\.\./);
  assert.notEqual(barBtn('Validate').attributes('disabled'), undefined);
  assert.notEqual(barBtn('Deploy').attributes('disabled'), undefined);
  g.release();
  await flush();
  assert.equal(barBtn('Save').attributes('disabled') !== undefined, true, 'clean again after saving');
});

test('read-only users get read-only editors without Save/Deploy', async () => {
  signIn(VIEWER);
  await open();
  await openEditor();
  assert.equal(compose().attributes('readonly') !== undefined, true);
  assert.equal(envArea().attributes('readonly') !== undefined, true);
  assert.equal(barBtn('Save'), undefined);
  assert.equal(barBtn('Deploy'), undefined);
  assert.equal(barBtn('Down'), undefined);
  assert.ok(barBtn('Validate'));
});

test('Validate posts the compose content and shows success, server and network failures; editing clears the banner', async () => {
  await open({ 'POST /api/stacks/validate': { body: { valid: true, message: 'looks good' } } });
  await openEditor();
  await barBtn('Validate').trigger('click');
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/stacks/validate')[0].json, { compose_content: shop.compose_content });
  assert.match(wrapper.find('.validation-banner.ok').text(), /Compose file is valid\./);
  await compose().setValue('services: {}');
  assert.equal(wrapper.find('.validation-banner').exists(), false, 'the banner is dropped when the content changes');

  api.restore();
  api = mockApi(routes({ 'POST /api/stacks/validate': { status: 400, body: { error: 'services.web.image is required' } } }));
  await barBtn('Validate').trigger('click');
  await flush();
  assert.match(wrapper.find('.validation-banner.bad').text(), /Validation failed/);
  assert.match(wrapper.find('.validation-banner.bad pre').text(), /services\.web\.image is required/);
  assert.equal(wrapper.find('.validation-banner.bad').attributes('role'), 'alert');

  api.restore();
  api = mockApi(routes({ 'POST /api/stacks/validate': { networkError: true } }));
  await barBtn('Validate').trigger('click');
  await flush();
  assert.match(wrapper.find('.validation-banner.bad pre').text(), /The server could not be reached\./);
});

test('Validate shows progress and cannot be started twice', async () => {
  const g = gate();
  await open({ 'POST /api/stacks/validate': () => g.hold({ body: { valid: true } }) });
  await openEditor();
  const validate = barBtn('Validate').element;
  validate.click();
  validate.click();
  await flush(2);
  assert.equal(api.callsTo('POST', '/api/stacks/validate').length, 1);
  assert.match(barBtn('Validating').text(), /Validating\.\.\./);
  g.release();
  await flush();
  assert.match(wrapper.find('.validation-banner.ok').text(), /Compose file is valid\./);
});

test('closing a dirty editor asks to discard; cancelling stays and confirming leaves', async () => {
  await open();
  await openEditor();
  await compose().setValue('dirty');
  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  await tick();
  assert.equal(confirmState.open, true);
  assert.equal(confirmState.confirmText, 'Discard');
  resolveConfirm(false);
  await flush();
  assert.ok(wrapper.find('.stack-studio-editor').exists());
  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(wrapper.find('.stack-studio-editor').exists(), false);
  assert.equal(cards().length, 2);
});

test('closing a clean editor needs no confirmation', async () => {
  await open();
  await openEditor();
  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  await tick();
  assert.equal(confirmState.open, false);
  assert.equal(wrapper.find('.stack-studio-editor').exists(), false);
});

test('beforeunload is blocked only while there are unsaved changes and the listener is removed on unmount', async () => {
  await open();
  await openEditor();
  const fire = () => {
    const event = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(event);
    return event.defaultPrevented;
  };
  assert.equal(fire(), false);
  await compose().setValue('dirty');
  assert.equal(fire(), true);
  wrapper.unmount();
  wrapper = null;
  assert.equal(fire(), false, 'listener is gone after unmount');
});

test('navigating away with unsaved changes asks for confirmation', async () => {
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
  await wrapper.find('textarea[aria-label="docker-compose.yml"]').setValue('dirty');

  const pending = hostRouter.push('/other');
  await tick();
  assert.equal(confirmState.open, true);
  assert.match(confirmState.message, /Leave this page and discard your unsaved changes\?/);
  resolveConfirm(false);
  await pending;
  assert.equal(hostRouter.currentRoute.value.path, '/stacks');

  const second = hostRouter.push('/other');
  await tick();
  resolveConfirm(true);
  await second;
  await flush();
  assert.equal(hostRouter.currentRoute.value.path, '/other');
});

test('Deploy runs the action, shows the console output and refreshes the list', async () => {
  await open({ 'POST /api/stacks/:id/deploy': { body: { output: 'Container shop-web-1 Started', status: 'running' } } });
  await card('shop').find('button[aria-label="Deploy stack shop"]').trigger('click');
  await flush();
  assert.equal(api.callsTo('POST', '/api/stacks/1/deploy').length, 1);
  assert.match(execModal().textContent, /Stack DEPLOY Succeeded/);
  assert.match(execModal().textContent, /Container shop-web-1 Started/);
  assert.equal(api.callsTo('GET', '/api/stacks').length, 2);
  bodyButton('Close').click();
  await flush();
  assert.equal(execModal(), null);
});

test('the console shows progress while running and blocks other actions and double starts', async () => {
  const g = gate();
  await open({ 'POST /api/stacks/:id/deploy': () => g.hold({ body: {} }), 'POST /api/stacks/:id/stop': { body: {} } });
  const deploy = card('shop').find('button[aria-label="Deploy stack shop"]');
  deploy.element.click();
  await flush(2);
  assert.match(execModal().textContent, /Running docker compose deploy on shop\.\.\./);
  assert.match(execModal().textContent, /Executing compose command on host/);
  assert.ok(execModal().parentElement.querySelector('.status-indicator.running'));
  assert.ok(card('blog').find('button[aria-label="Deploy stack blog"]').attributes('disabled') !== undefined);
  assert.ok(card('shop').find('button[aria-label="Stop stack shop"]').attributes('disabled') !== undefined);
  deploy.element.click();
  assert.equal(api.callsTo('POST', '/api/stacks/1/deploy').length, 1);
  g.release();
  await flush();
  assert.match(execModal().textContent, /docker compose deploy completed successfully\./);
});

test('deploy failures show the output, approval requests and the explanation slot', async () => {
  await open({ 'POST /api/stacks/:id/deploy': { status: 422, body: { error: 'compose up failed', output: 'port is already allocated', approval_id: 12, explanation: { cause: 'port' } } } });
  await card('shop').find('button[aria-label="Deploy stack shop"]').trigger('click');
  await flush();
  assert.match(execModal().textContent, /Stack DEPLOY Failed/);
  assert.match(execModal().textContent, /port is already allocated/);
  assert.match(execModal().textContent, /Approval request #12 was created\./);
  assert.ok(execModal().querySelector('.status-indicator.error'));
  assert.equal(execModal().querySelector('.slot-stub[data-slot="stack-run-error"]').getAttribute('data-explanation'), '{"cause":"port"}');
});

test('deploy network failures and 403s are reported in the console', async () => {
  await open({ 'POST /api/stacks/:id/deploy': { status: 403, body: { error: 'Deploying is not permitted' } } });
  await card('shop').find('button[aria-label="Deploy stack shop"]').trigger('click');
  await flush();
  assert.match(execModal().textContent, /Deploying is not permitted/);
  bodyButton('Close').click();
  await flush();

  api.restore();
  api = mockApi(routes({ 'POST /api/stacks/:id/deploy': { networkError: true } }));
  await card('shop').find('button[aria-label="Deploy stack shop"]').trigger('click');
  await flush();
  assert.match(execModal().textContent, /Action Failed/);
  assert.match(execModal().textContent, /The server could not be reached\./);
  assert.ok(card('shop').find('button[aria-label="Deploy stack shop"]').attributes('disabled') === undefined, 'actions are enabled again');
});

test('Deploy from the editor saves unsaved changes first and aborts if saving fails', async () => {
  await open({ 'PUT /api/stacks/:id': { status: 400, body: { error: 'invalid compose' } }, 'POST /api/stacks/:id/deploy': { body: {} } });
  await openEditor();
  await compose().setValue('changed');
  await barBtn('Save & Deploy').trigger('click');
  await flush();
  assert.equal(api.callsTo('PUT', '/api/stacks/1').length, 1);
  assert.equal(api.callsTo('POST', '/api/stacks/1/deploy').length, 0, 'no deploy after a failed save');
  assert.equal(execModal(), null);

  api.restore();
  api = mockApi(routes({ 'PUT /api/stacks/:id': { body: {} }, 'POST /api/stacks/:id/deploy': { body: { status: 'running' } } }));
  await barBtn('Save & Deploy').trigger('click');
  await flush();
  assert.equal(api.callsTo('PUT', '/api/stacks/1').length, 1);
  assert.equal(api.callsTo('POST', '/api/stacks/1/deploy').length, 1);
  assert.match(execModal().textContent, /Succeeded/);
});

test('Stop and Restart post to their endpoints; Restart needs its permission', async () => {
  signIn({ ...VIEWER, can_create_deployments: true, can_stop: true });
  sharedState.envStopPermission = true;
  await open({ 'POST /api/stacks/:id/stop': { body: { output: 'stopped' } }, 'POST /api/stacks/:id/restart': { body: {} } });
  await openEditor();
  assert.equal(barBtn('Restart'), undefined);
  await barBtn('Stop').trigger('click');
  await flush();
  assert.equal(api.callsTo('POST', '/api/stacks/1/stop').length, 1);
  assert.match(execModal().textContent, /Stack STOP Succeeded/);
  bodyButton('Close').click();
  await flush();

  wrapper.unmount();
  api.restore();
  signIn(ADMIN);
  await open({ 'POST /api/stacks/:id/restart': { body: {} } });
  await openEditor();
  await barBtn('Restart').trigger('click');
  await flush();
  assert.equal(api.callsTo('POST', '/api/stacks/1/restart').length, 1);
});

test('Down asks for confirmation first; cancelling sends nothing', async () => {
  await open({ 'POST /api/stacks/:id/down': { body: { output: 'removed' } } });
  await openEditor();
  await barBtn('Down').trigger('click');
  await tick();
  assert.equal(confirmState.variant, 'danger');
  assert.match(confirmState.message, /docker compose down for "shop"/);
  resolveConfirm(false);
  await flush();
  assert.equal(api.callsTo('POST', '/api/stacks/1/down').length, 0);

  await barBtn('Down').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(api.callsTo('POST', '/api/stacks/1/down').length, 1);
  assert.match(execModal().textContent, /Stack DOWN Succeeded/);
});

test('Delete asks first, optionally takes the stack down, and reloads', async () => {
  await open({ 'DELETE /api/stacks/:id': { body: {} } });
  await card('shop').find('button[aria-label="Delete stack shop"]').trigger('click');
  assert.match(dialogEl().textContent, /Delete stack "shop"\?/);
  bodyButton('Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);

  await card('shop').find('button[aria-label="Delete stack shop"]').trigger('click');
  await flush();
  bodyButton('Delete').click();
  await flush();
  assert.deepEqual(api.callsTo('DELETE', '/api/stacks/1')[0].query, {});
  assert.equal(toast().title, 'Stack deleted');

  await card('shop').find('button[aria-label="Delete stack shop"]').trigger('click');
  await flush();
  setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
  await flush();
  bodyButton('Delete').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/stacks/1')[1].query.down, 'true');
});

test('Delete failures show the server error with command output and keep the dialog', async () => {
  await open({ 'DELETE /api/stacks/:id': { status: 500, body: { error: 'compose down failed', output: 'network busy' } } });
  await card('shop').find('button[aria-label="Delete stack shop"]').trigger('click');
  await flush();
  bodyButton('Delete').click();
  await flush();
  assert.equal(toast().title, 'Delete failed');
  assert.match(toast().message, /compose down failed\nnetwork busy/);
  assert.ok(dialogEl());

  api.restore();
  api = mockApi(routes({ 'DELETE /api/stacks/:id': { networkError: true } }));
  bodyButton('Delete').click();
  await flush();
  assert.equal(toast().message, 'The server could not be reached.');
});

test('Delete is guarded against double clicks and cannot be dismissed while running; deleting the open stack closes the editor', async () => {
  const g = gate();
  await open({ 'DELETE /api/stacks/:id': () => g.hold({ body: {} }) });
  await openEditor();
  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  await card('shop').find('button[aria-label="Delete stack shop"]').trigger('click');
  await flush();
  const del = bodyButton('Delete');
  del.click();
  del.click();
  await flush(2);
  assert.equal(api.callsTo('DELETE', '/api/stacks/1').length, 1);
  assert.match(bodyButton(/Deleting/).textContent, /Deleting\.\.\./);
  pressKey('Escape');
  await flush();
  assert.ok(dialogEl());
  g.release();
  await flush();
  assert.equal(dialogEl(), null);
});

test('a stale list response does not replace a newer one, and late responses after unmount are ignored', async () => {
  const slow = gate();
  let calls = 0;
  await open({ 'GET /api/stacks': () => { calls += 1; return calls === 2 ? slow.hold({ body: [blog] }) : { body: [shop] }; } });
  await findButton(wrapper, 'Refresh').trigger('click');
  await tick();
  const again = findButton(wrapper, 'Refresh').element;
  again.disabled = false;
  again.click();
  await flush();
  slow.release();
  await flush();
  assert.deepEqual(cards().map((c) => c.find('.stack-name').text()), ['shop']);

  const late = gate();
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/stacks': () => late.hold({ body: [shop] }) }, { settle: 3 });
  wrapper.unmount();
  wrapper = null;
  late.release();
  await flush();
  assert.equal(document.body.querySelectorAll('.stack-card').length, 0);
});

test('an outdated services lookup is ignored when another stack is opened', async () => {
  const slow = gate();
  await open({
    'GET /api/stacks/:id': (req) =>
      req.path.endsWith('/1') ? slow.hold({ body: { containers: [{ id: 'old', name: 'old-container', state: 'running', status: 'Up' }] } }) : { body: { containers: [] } },
  });
  await card('shop').trigger('click');
  await flush(2);
  await wrapper.find('button[aria-label="Back to Stacks"]').trigger('click');
  await card('blog').trigger('click');
  await flush();
  slow.release();
  await flush();
  assert.doesNotMatch(wrapper.find('.stack-services').text(), /old-container/);
});
