import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ContainerTable from '../../../src/components/ContainerTable.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { admin, signIn, resetSession, makeRouter, byText, wrap } from './_helpers.js';

const web = { id: 'aaaaaaaaaaaa1111', name: 'web', image: 'nginx:1.25', state: 'running', status: 'Up', created: 1700000000 };
const db = { id: 'bbbbbbbbbbbb2222', name: 'db', image: 'pg:16', state: 'exited', status: 'Exited', created: 1690000000 };
const ghost = { id: 'ffffffffffff6666', name: 'ghost', status: '' };

let wrapper = null;
let api = null;
let tokenCounter = 100;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  if (confirmState.open) resolveConfirm(false);
  sharedState.localNodeId = '';
  sharedState.deploymentMode = 'standalone';
  resetSession();
});

async function mountTable({ routes = {}, props = {}, user = admin, list = [web, db] } = {}) {
  tokenCounter += 1;
  signIn(user, { jti: tokenCounter });
  api = mockApi({ 'GET /api/containers': { body: list }, ...routes });
  const router = makeRouter([
    { path: '/', component: { template: '<div />' } },
    { path: '/containers/:id', component: { template: '<div />' } },
  ]);
  router.push('/');
  await router.isReady();
  wrapper = mount(ContainerTable, { attachTo: document.body, props, global: { plugins: [router] } });
  await flush();
}
const rows = () => wrapper.findAll('tr.container-row');
const rowOf = (name) => rows().find((r) => r.get('.container-title').text().includes(name));
const header = (label) => wrapper.findAll('thead th').find((th) => th.text().startsWith(label));
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });
const bulkButton = (label) => byText(wrapper.element, '.ux-bulk-btn', label);
const selectRows = async (...names) => {
  for (const n of names) await wrap(rowOf(n).get('input[type="checkbox"]').element).setValue(true);
};
const confirmModal = () => document.body.querySelector('[aria-labelledby="ctr-confirm-title"]');
const updateModal = () => document.body.querySelector('[aria-labelledby="ctr-update-title"]');

test('every sortable header toggles its own column, including the hub-only Node column', async () => {
  sharedState.deploymentMode = 'hub';
  await mountTable();
  for (const label of ['Container', 'Node', 'Image', 'Status', 'State']) {
    const seen = [];
    for (let i = 0; i < 3; i += 1) {
      await header(label).get('button').trigger('click');
      seen.push(header(label).attributes('aria-sort'));
    }
    assert.ok(seen.every((s) => s === 'ascending' || s === 'descending'), label);
    assert.notEqual(seen[0], seen[1], `${label} flips direction`);
    assert.equal(seen[0], seen[2], `${label} flips back`);
  }
  assert.equal(header('Node').attributes('aria-sort'), 'none');
  await header('Node').get('button').trigger('click');
  assert.equal(header('Node').attributes('aria-sort'), 'ascending', 'a newly chosen column starts ascending');
  assert.equal(header('Node').get('.ux-sort-ind').text(), '\u2191');
});

test('optional columns can be sorted and widen the empty-state row', async () => {
  await mountTable({ list: [] });
  await byText(wrapper.element, 'button', 'Columns').trigger('click');
  const option = (label) => wrap(byText(wrapper.element, '.ux-col-option', label).element.querySelector('input'));
  const before = Number(wrapper.get('tbody td[colspan]').attributes('colspan'));
  await option('Health').setValue(true);
  await option('Ports').setValue(true);
  await option('IP Address').setValue(true);
  assert.equal(Number(wrapper.get('tbody td[colspan]').attributes('colspan')), before + 3);
  wrapper.unmount();
  api.restore();

  await mountTable();
  localStorage.setItem('lh.ux.containerTable.v1', JSON.stringify({ columns: { health: true, ports: true, ip: true, created: true } }));
  wrapper.unmount();
  api.restore();
  await mountTable();
  for (const label of ['Created', 'Health', 'IP Address']) {
    await header(label).get('button').trigger('click');
    assert.equal(header(label).attributes('aria-sort'), 'ascending', label);
  }
});

test('Escape inside the columns menu or on its button closes it', async () => {
  await mountTable();
  const toggle = () => byText(wrapper.element, 'button', 'Columns');
  await toggle().trigger('click');
  await wrapper.get('.ux-col-menu').trigger('keydown', { key: 'Escape' });
  assert.equal(wrapper.find('.ux-col-menu').exists(), false);
  await toggle().trigger('click');
  await toggle().trigger('keydown', { key: 'Escape' });
  assert.equal(wrapper.find('.ux-col-menu').exists(), false);
});

test('clicking inside the selection cell does not open the container; unticking a row removes it from the bulk bar', async () => {
  await mountTable();
  await selectRows('web', 'db');
  assert.equal(wrapper.get('.ux-bulk-count').text(), '2 selected');
  await wrapper.get('td.ux-select-col[data-label="Select"]').trigger('click');
  await wrap(rowOf('web').get('input[type="checkbox"]').element).setValue(false);
  assert.equal(wrapper.get('.ux-bulk-count').text(), '1 selected');
});

test('unknown state, missing node id and a container without an image render fallbacks', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub-main';
  await mountTable({ list: [ghost, { ...web, node_id: 'edge-1' }] });
  assert.equal(rowOf('ghost').get('.status-pill').text(), 'UNKNOWN');
  assert.equal(rowOf('ghost').get('.node-badge').text(), 'hub-main');
  assert.equal(rowOf('web').get('.node-badge').text(), 'edge-1');
  sharedState.localNodeId = '';
  await wrapper.setProps({ searchQuery: 'gho' });
  assert.equal(rows().length, 1);
  await wrapper.setProps({ searchQuery: 'nginx' });
  assert.equal(rows().length, 1, 'a missing image or name never breaks the search');
});

test('a hub container with no node id and no local node id shows "local"', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = '';
  await mountTable({ list: [web] });
  assert.equal(rowOf('web').get('.node-badge').text(), 'local');
});

test('Start on a stopped row asks for confirmation with the start icon, and the bulk Start dry-runs first', async () => {
  await mountTable({
    routes: {
      'POST /api/containers/:id/action': { body: {} },
      'POST /api/operations/:op/run': (req) => ({ body: req.json.dry_run ? { run: { message: 'dry ok' } } : {} }),
    },
  });
  await rowOf('db').get('button[aria-label^="Start"]').trigger('click');
  await flush();
  assert.ok(confirmModal());
  assert.ok(confirmModal().querySelector('.modal-icon svg polygon'), 'start icon shown');
  assert.match(confirmModal().textContent, /start/);
  confirmModal().querySelector('.modal-btn.cancel').click();
  await flush();
  assert.equal(confirmModal(), null);

  await selectRows('db');
  await bulkButton('Start').trigger('click');
  await flush();
  assert.equal(confirmState.open, true);
  assert.deepEqual(confirmState.details, ['dry ok']);
  assert.equal(confirmState.variant, 'default');
  resolveConfirm(true);
  await flush();
  assert.equal(toast().message, 'start: 1 succeeded.');
});

test('bulk dry-run summaries fall back to "<action> <name>" on success and "<name>: <error>" on failure', async () => {
  await mountTable({
    routes: { 'POST /api/operations/:op/run': (req) => (req.json.params.container === 'web' ? { body: {} } : { status: 500, body: { error: 'denied' } }) },
  });
  await selectRows('web', 'db');
  await bulkButton('Restart').trigger('click');
  await flush();
  assert.deepEqual(confirmState.details, ['db: denied', 'restart web']);
  resolveConfirm(false);
  await flush();

  await wrap(rowOf('web').get('input[type="checkbox"]').element).setValue(false);
  await wrap(rowOf('db').get('input[type="checkbox"]').element).setValue(false);
  const stoppedOnly = { ...db, state: 'running', name: 'cache' };
  api.restore();
  wrapper.unmount();
  await mountTable({
    list: [stoppedOnly],
    routes: { 'POST /api/operations/:op/run': { status: 500, body: { error: 'denied' } } },
  });
  await selectRows('cache');
  await bulkButton('Stop').trigger('click');
  await flush();
  assert.deepEqual(confirmState.details, ['cache: denied']);
});

test('the select-all checkbox clears the visible selection when everything is already selected', async () => {
  await mountTable();
  const all = () => wrap(wrapper.get('thead input[type="checkbox"]').element);
  await all().setValue(true);
  assert.equal(wrapper.get('.ux-bulk-count').text(), '2 selected');
  await all().setValue(false);
  assert.equal(wrapper.find('.ux-bulk-bar').exists(), false);
});

test('Update without a known digest sends an empty digest; a findings-only report shows an empty plan', async () => {
  await mountTable({
    props: { updatesByContainer: { web: { update_available: true } } },
    routes: {
      'POST /api/updates/apply': (req) => (req.json.dry_run
        ? { body: { findings: [{ severity: 'info', message: 'note' }] } }
        : { body: { message: '' } }),
    },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  assert.equal(api.callsTo('POST', '/api/updates/apply')[0].json.digest, '');
  assert.match(updateModal().textContent, /\[info\]\s*note/);
  assert.equal(updateModal().querySelector('.update-modal-box.error'), null);
  byText(updateModal(), 'button', 'Confirm Update').element.click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/updates/apply')[1].json.digest, '');
  assert.deepEqual(toast(), { title: 'Container updated', message: 'Completed.', type: 'success' });
});

test('a blocked dry-run without a message shows the default reason', async () => {
  await mountTable({
    props: { updatesByContainer: { web: { update_available: true, new_digest: 'sha256:x' } } },
    routes: { 'POST /api/updates/apply': { body: { plan: 'p', run: { status: 'blocked' }, findings: [] } } },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  assert.match(updateModal().textContent, /Blocked by preflight check\./);
});

test('a dry-run report that is empty and not ok falls back to the request error', async () => {
  await mountTable({
    props: { updatesByContainer: { web: { update_available: true } } },
    routes: { 'POST /api/updates/apply': { status: 403, body: { error: 'updates are disabled' } } },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  assert.match(updateModal().textContent, /updates are disabled/);
});

test('a rolled-back update without a message still explains itself', async () => {
  await mountTable({
    props: { updatesByContainer: { web: { update_available: true } } },
    routes: { 'POST /api/updates/apply': (req) => ({ body: req.json.dry_run ? { plan: 'p' } : { status: 'rolled_back' } }) },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  byText(updateModal(), 'button', 'Confirm Update').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Update rolled back', message: 'Completed.', type: 'warning' });
});
