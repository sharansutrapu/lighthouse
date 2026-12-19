import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory, RouterView } from 'vue-router';
import ContainerEditorView from '../../../src/features/container-editor/ContainerEditorView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, richSpec, setValue, signIn, signOut, text } from './_helpers.js';

const Blank = { render: () => h('div', { id: 'blank' }) };
const Root = { render: () => [h(RouterView), h(ConfirmDialog)] };

let api;
let wrapper;
let router;

const settle = async (rounds = 10) => {
  for (let i = 0; i < rounds; i += 1) await new Promise((resolve) => setImmediate(resolve));
};
const tick = async (ms) => {
  mock.timers.tick(ms);
  await settle();
};

const specReply = (over = {}) => ({
  spec: richSpec(),
  name: 'web',
  image: 'registry.example.com/team/web:1.4.2',
  state: 'running',
  editable: true,
  can_edit_dangerous: true,
  can_force: false,
  anonymous_volumes: [],
  findings: [],
  ...over,
});
const planReply = () => ({
  changes: [{ path: 'image', section: 'basics', kind: 'changed', risk: 'low', old: 'a', new: 'b' }],
  findings: [],
  in_place_ok: false,
  recreate_required: true,
});

async function setup({ routes = {}, path = '/containers/c1/edit' } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  api = mockApi({
    'GET /api/containers/:id/spec': { body: specReply() },
    'POST /api/containers/:id/spec/plan': { body: planReply() },
    'GET /api/containers/:id/spec/history': { body: [] },
    'GET /api/containers/:id/compose': { body: { yaml: 'services: {}', service: 'web' } },
    'GET /api/networks': { body: [] },
    'GET /api/containers': { body: [] },
    ...routes,
  });
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/containers', component: Blank },
      { path: '/containers/:id', component: Blank },
      { path: '/containers/:id/edit', component: ContainerEditorView },
    ],
  });
  router.push(path);
  await router.isReady();
  wrapper = mount(Root, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}

test.afterEach(() => {
  resolveConfirm(false);
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  sharedState.toast.visible = false;
  resetDom();
});

const headerButton = (label) => $$('.ce-header-actions button').find((b) => b.textContent.trim() === label);
const dialogTitle = () => $('[role="dialog"] h2')?.textContent;
const panelApply = () => $('.ce-changes-foot .ce-btn-primary');
const planned = async () => {
  setValue(byLabel('Image'), 'nginx:1.27');
  await settle(2);
  await tick(450);
};

test('closing the compose dialog returns to the editor', async () => {
  await setup();
  headerButton('Export compose').click();
  await settle();
  assert.equal(dialogTitle(), 'Compose service for web');
  button('Close', $('[role="dialog"]')).click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
});

test('cancelling the rename dialog changes nothing', async () => {
  await setup();
  headerButton('Rename…').click();
  await settle();
  assert.ok($('[role="dialog"]'));
  button('Cancel', $('[role="dialog"]')).click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
  assert.equal(api.callsTo('POST', '/api/containers/c1/rename').length, 0);
});

test('cancelling the duplicate dialog changes nothing', async () => {
  await setup();
  headerButton('Duplicate…').click();
  await settle();
  assert.ok($('[role="dialog"]'));
  button('Cancel', $('[role="dialog"]')).click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
});

test('closing the import dialog returns to the editor without changing the form', async () => {
  await setup();
  headerButton('Import docker run').click();
  await settle();
  assert.ok($('[role="dialog"]'));
  button('Cancel', $('[role="dialog"]')).click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
});

test('an apply that reports no new container and no message still opens the same container', async () => {
  await setup({ routes: { 'POST /api/containers/:id/spec/apply': { body: { status: 'applied', result: { data: {} } } } } });
  await planned();
  panelApply().click();
  await settle();
  button('Recreate container').click();
  await settle();
  button('Open container').click();
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers/c1');
});

test('an in-place apply without a message says the container was updated by name', async () => {
  let loads = 0;
  await setup({
    routes: {
      'GET /api/containers/:id/spec': () => ({ body: specReply({ spec: { ...richSpec(), image: ++loads === 1 ? richSpec().image : 'nginx:1.27' } }) }),
      'POST /api/containers/:id/spec/apply': { body: { status: 'applied', result: { data: { mode: 'in_place' } } } },
    },
  });
  await planned();
  panelApply().click();
  await settle();
  button('Recreate container').click();
  await settle();
  button('Keep editing').click();
  await settle();
  assert.equal(sharedState.toast.title, 'Updated');
  assert.match(sharedState.toast.message, /web was updated/);
  assert.ok(text().length > 0);
});

test('a query-only route change keeps the form and does not reload the container', async () => {
  await setup();
  setValue(byLabel('Image'), 'nginx:1.27');
  await settle(2);
  await router.push('/containers/c1/edit?tab=env');
  await settle();
  assert.equal(byLabel('Image').value, 'nginx:1.27');
  assert.equal(api.callsTo('GET', '/api/containers/c1/spec').length, 1);
  assert.equal($('[role="dialog"]'), null, 'no leave prompt appears');
});

test('a reply without a findings list shows no notes, and an anonymous-volume finding without a volume list still renders', async () => {
  await setup({ routes: { 'GET /api/containers/:id/spec': { body: (() => { const r = specReply(); delete r.findings; delete r.anonymous_volumes; return r; })() } } });
  assert.equal($('.ce-findings'), null);
  assert.ok(byLabel('Image'));
  wrapper.unmount();
  api.restore();
  mock.timers.reset();
  await setup({
    routes: { 'GET /api/containers/:id/spec': { body: (() => { const r = specReply({ findings: [{ code: 'anonymous_volumes', severity: 'warn', message: 'Anonymous volumes exist' }] }); delete r.anonymous_volumes; return r; })() } },
  });
  assert.ok(byLabel('Image'));
});

test('a container whose state is not reported is shown as unknown', async () => {
  await setup({ routes: { 'GET /api/containers/:id/spec': { body: specReply({ state: '' }) } } });
  assert.match(text(), /unknown/);
});
