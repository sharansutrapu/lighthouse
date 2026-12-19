import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ContainerTable from '../../../src/components/ContainerTable.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { admin, signIn, resetSession, makeRouter, byText, key, wrap, gate, held } from './_helpers.js';

const containers = () => [
  { id: 'aaaaaaaaaaaa1111', name: 'web', image: 'nginx:1.25', state: 'running', status: 'Up 2 hours (healthy)', created: 1700000000, cpu: 12.34, memory: 1048576, labels: { 'com.docker.compose.project': 'shop' }, networks: { IPAddress: '10.0.0.5' }, ports: [{ PublicPort: 8080, PrivatePort: 80, Type: 'tcp' }] },
  { id: 'bbbbbbbbbbbb2222', name: 'db', image: 'registry:5000/team/pg:16', state: 'exited', status: 'Exited (0) 1 hour ago', created: 1690000000, labels: { 'com.docker.compose.project': 'shop' } },
  { id: 'cccccccccccc3333', name: 'lighthouse', image: 'lh:latest', state: 'running', status: 'Up 9 days', is_platform: true, created: 1600000000 },
  { id: 'dddddddddddd4444', name: 'remote-api', image: 'api', state: 'running', status: 'Up', node_id: 'node-b', is_remote: true, capabilities: { actions: false, shell: false, logs: true, inspect: false } },
];
const standalone = { id: 'eeeeeeeeeeee5555', name: 'cache', image: 'redis', state: 'running', status: 'Up', networks: { Networks: { bridge: { IPAddress: '172.17.0.9' } } } };

let wrapper = null;
let api = null;
let router = null;
let tokenCounter = 0;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  if (confirmState.open) resolveConfirm(false);
  sharedState.envStartPermission = false;
  sharedState.envStopPermission = false;
  sharedState.envShellPermission = false;
  sharedState.localNodeId = '';
  resetSession();
});

async function mountTable({ routes = {}, props = {}, user = admin, list = containers() } = {}) {
  tokenCounter += 1;
  signIn(user, { jti: tokenCounter });
  api = mockApi({ 'GET /api/containers': { body: list }, ...routes });
  router = makeRouter([
    { path: '/', component: { template: '<div />' } },
    { path: '/logs', component: { template: '<div />' } },
    { path: '/shell', component: { template: '<div />' } },
    { path: '/containers/:id', component: { template: '<div />' } },
  ]);
  router.push('/');
  await router.isReady();
  wrapper = mount(ContainerTable, { attachTo: document.body, props, global: { plugins: [router] } });
  await flush();
}
const rows = () => wrapper.findAll('tr.container-row');
const names = () => rows().map((r) => r.get('.container-title').text().replace('⚡ PLATFORM', '').trim());
const rowOf = (name) => rows().find((r) => r.get('.container-title').text().includes(name));
const btn = (name, label) => {
  const found = rowOf(name).find(`button[aria-label^="${label}"]`);
  return found.exists() ? found : undefined;
};
const confirmModal = () => document.body.querySelector('[aria-labelledby="ctr-confirm-title"]');
const updateModal = () => document.body.querySelector('[aria-labelledby="ctr-update-title"]');
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });
const actionCalls = () => api.calls.filter((c) => /\/api\/containers\/[^/]+\/action$/.test(c.path));
const header = (label) => wrapper.findAll('thead th').find((th) => th.text().startsWith(label));
const opsCalls = () => api.calls.filter((c) => c.path.startsWith('/api/operations/'));
const restricted = { id: 3, username: 'rita', is_admin: false, can_start: true };

test('shows a loading placeholder, then rows with short ids, image name/tag, state and status', async () => {
  tokenCounter += 1;
  signIn(admin, { jti: tokenCounter });
  const g = gate();
  api = mockApi({ 'GET /api/containers': held(g, { body: containers() }) });
  router = makeRouter();
  wrapper = mount(ContainerTable, { attachTo: document.body, global: { plugins: [router] } });
  await flush(1);
  assert.ok(wrapper.find('.table-loading').exists());
  assert.equal(rows().length, 0);
  g.release();
  await flush();
  assert.equal(wrapper.find('.table-loading').exists(), false);
  assert.deepEqual(names(), ['lighthouse', 'db', 'remote-api', 'web'], 'platform containers always come first, then by name');
  assert.equal(rowOf('web').get('.container-id').text(), 'aaaaaaaaaaaa');
  assert.equal(rowOf('web').get('.image-name').text(), 'nginx');
  assert.equal(rowOf('web').get('.image-tag').text(), '1.25');
  assert.equal(rowOf('db').get('.image-name').text(), 'registry:5000/team/pg', 'a registry port is not mistaken for a tag');
  assert.equal(rowOf('db').get('.image-tag').text(), '16');
  assert.equal(rowOf('web').get('.status-pill').text(), 'RUNNING');
  assert.ok(rowOf('db').get('.status-pill').classes().includes('is-stopped'));
  assert.equal(rowOf('web').get('.uptime-label').text(), 'Up 2 hours (healthy)');
  assert.match(rowOf('web').get('.date-label').text(), /2023/);
  assert.ok(rowOf('lighthouse').find('.platform-badge').exists());
  assert.equal(wrapper.get('.table-footer').text(), 'Showing 4 containers');
});

test('empty states differ for the stopped filter and for no matches', async () => {
  await mountTable({ list: [], props: { stateFilter: 'stopped' } });
  assert.equal(wrapper.get('.empty-title').text(), 'No anomalies');
  assert.match(wrapper.get('.empty-text').text(), /currently running/);
  await wrapper.setProps({ searchQuery: 'zzz' });
  assert.equal(wrapper.get('.empty-title').text(), 'No containers found');
  assert.equal(wrapper.find('.table-footer').exists(), false);
});

test('search, state and node filters narrow the list', async () => {
  await mountTable({ list: [...containers(), standalone] });
  await wrapper.setProps({ searchQuery: 'NGINX' });
  assert.deepEqual(names(), ['web'], 'matches image, case-insensitively');
  await wrapper.setProps({ searchQuery: '172.17' });
  assert.deepEqual(names(), ['cache'], 'matches the IP address');
  await wrapper.setProps({ searchQuery: '10.0.0.5' });
  assert.deepEqual(names(), ['web']);
  await wrapper.setProps({ searchQuery: '' });
  await wrapper.setProps({ stateFilter: 'running' });
  assert.ok(!names().includes('db'));
  await wrapper.setProps({ stateFilter: 'stopped' });
  assert.deepEqual(names(), ['db']);
  await wrapper.setProps({ stateFilter: 'all', nodeFilter: 'node-b' });
  assert.deepEqual(names(), ['remote-api']);
  assert.equal(wrapper.get('.table-footer').text(), 'Showing 1 container');
});

test('sorting toggles direction, exposes aria-sort, and persists the preference', async () => {
  await mountTable({ list: [...containers(), standalone] });
  assert.equal(header('Container').attributes('aria-sort'), 'ascending');
  assert.equal(header('Image').attributes('aria-sort'), 'none');
  await header('Container').get('button').trigger('click');
  assert.equal(header('Container').attributes('aria-sort'), 'descending');
  assert.deepEqual(names(), ['lighthouse', 'web', 'remote-api', 'db', 'cache'], 'platform pinned first; others reversed');
  await header('Image').get('button').trigger('click');
  assert.equal(header('Image').attributes('aria-sort'), 'ascending');
  assert.equal(header('Container').attributes('aria-sort'), 'none');
  assert.deepEqual(JSON.parse(localStorage.getItem('lh.ux.containerTable.v1')).sortKey, 'image');
});

test('saved preferences are restored and the prefs key can be namespaced', async () => {
  localStorage.setItem('custom.key', JSON.stringify({ sortKey: 'state', sortDir: 'desc', groupByStack: true, columns: { health: true, created: false } }));
  await mountTable({ props: { prefsKey: 'custom.key' } });
  assert.equal(header('State').attributes('aria-sort'), 'descending');
  assert.ok(wrapper.find('.ux-group-row').exists());
  assert.ok(header('Health'));
  assert.equal(header('Created'), undefined);
});

test('the columns menu toggles optional columns, saves them, and closes on outside click and Escape', async () => {
  await mountTable({ list: [containers()[0]] });
  const toggle = () => byText(wrapper.element, 'button', 'Columns');
  assert.equal(header('Health'), undefined);
  assert.equal(header('IP Address'), undefined);
  await toggle().trigger('click');
  assert.equal(toggle().attributes('aria-expanded'), 'true');
  const option = (label) => wrap(byText(wrapper.element, '.ux-col-option', label).element.querySelector('input'));
  await option('Health').setValue(true);
  await option('Ports').setValue(true);
  await option('IP Address').setValue(true);
  await option('Created').setValue(false);
  assert.ok(header('Health'));
  assert.ok(header('Ports'));
  assert.ok(header('IP Address'));
  assert.equal(header('Created'), undefined);
  assert.equal(rowOf('web').get('.ux-health-badge').text(), 'Healthy');
  assert.equal(rowOf('web').find('[data-label="Ports"]').text(), '8080→80/tcp');
  assert.equal(rowOf('web').find('[data-label="IP"]').text(), '10.0.0.5');
  assert.deepEqual(JSON.parse(localStorage.getItem('lh.ux.containerTable.v1')).columns, { health: true, ports: true, ip: true, created: false });

  await wrap(wrapper.get('.ux-col-menu').element).trigger('click');
  assert.ok(wrapper.find('.ux-col-menu').exists(), 'clicks inside keep the menu open');
  document.body.click();
  await flush(1);
  assert.equal(wrapper.find('.ux-col-menu').exists(), false);
  await toggle().trigger('click');
  await toggle().trigger('keydown', { key: 'Escape' });
  assert.equal(wrapper.find('.ux-col-menu').exists(), false);
});

test('group by stack shows stack headers with counts, collapses groups and keeps standalone last', async () => {
  await mountTable({ list: [...containers(), standalone] });
  await byText(wrapper.element, 'button', 'Group by stack').trigger('click');
  const groups = wrapper.findAll('.ux-group-row');
  assert.deepEqual(groups.map((g) => g.get('.ux-group-name').text()), ['shop', 'Standalone']);
  assert.equal(groups[0].get('.ux-group-count').text(), '2');
  assert.equal(groups[1].get('.ux-group-count').text(), '3');
  assert.equal(byText(wrapper.element, 'button', 'Group by stack').attributes('aria-pressed'), 'true');
  await groups[0].get('button').trigger('click');
  assert.equal(groups[0].get('button').attributes('aria-expanded'), 'false');
  assert.equal(rowOf('web').element.style.display, 'none');
  assert.equal(rowOf('cache').element.style.display, '');
  await groups[0].get('button').trigger('click');
  assert.equal(rowOf('web').element.style.display, '');
});

test('row checkboxes, select-all (with indeterminate state) and Clear drive the bulk bar', async () => {
  await mountTable();
  assert.equal(wrapper.find('.ux-bulk-bar').exists(), false);
  const selectAll = () => wrapper.get('thead input[type="checkbox"]');
  await wrap(rowOf('web').get('input[type="checkbox"]').element).setValue(true);
  assert.equal(wrapper.get('.ux-bulk-count').text(), '1 selected');
  assert.equal(selectAll().element.indeterminate, true);
  await selectAll().trigger('change');
  assert.equal(wrapper.get('.ux-bulk-count').text(), '4 selected');
  assert.equal(selectAll().element.checked, true);
  await selectAll().trigger('change');
  assert.equal(wrapper.find('.ux-bulk-bar').exists(), false);
  await selectAll().trigger('change');
  await byText(wrapper.element, '.ux-bulk-btn', 'Clear').trigger('click');
  assert.equal(wrapper.find('.ux-bulk-bar').exists(), false);
});

test('row actions follow state, platform protection, remote capabilities and the admin role', async () => {
  await mountTable();
  assert.ok(btn('web', 'Stop'));
  assert.equal(btn('web', 'Start'), undefined, 'running containers cannot be started');
  assert.ok(btn('web', 'Restart'));
  assert.ok(btn('web', 'Open shell'));
  assert.ok(btn('web', 'Remove'));
  assert.ok(btn('web', 'View logs'));
  assert.ok(btn('db', 'Start'));
  assert.equal(btn('db', 'Stop'), undefined);
  assert.equal(btn('db', 'Open shell'), undefined, 'stopped containers have no shell');
  assert.equal(btn('lighthouse', 'Stop'), undefined, 'the platform container cannot be stopped');
  assert.equal(btn('lighthouse', 'Remove'), undefined, 'or removed');
  assert.equal(btn('lighthouse', 'Open shell'), undefined);
  assert.ok(btn('lighthouse', 'Restart'));
  assert.match(rowOf('remote-api').text(), /Summary only/);
  for (const label of ['Start', 'Stop', 'Restart', 'Remove', 'Open shell']) assert.equal(btn('remote-api', label), undefined, label);
  assert.ok(btn('remote-api', 'View logs'));
});

test('non-admin users only see the actions they hold and the server allows', async () => {
  sharedState.envStartPermission = true;
  await mountTable({ user: restricted });
  assert.ok(btn('db', 'Start'));
  assert.equal(btn('web', 'Stop'), undefined);
  assert.equal(btn('web', 'Restart'), undefined);
  assert.equal(btn('web', 'Remove'), undefined);
  assert.equal(btn('web', 'Open shell'), undefined);
  assert.ok(btn('web', 'View logs'), 'logs stay available');
  wrapper.unmount();
  wrapper = null;
  api.restore();

  sharedState.envStartPermission = false;
  await mountTable({ user: restricted });
  assert.equal(btn('db', 'Start'), undefined, 'a user right alone is not enough without the server-wide setting');
});

test('a confirmed action POSTs the action as form data once, shows progress, toasts and reloads', async () => {
  const g = gate();
  await mountTable({ routes: { 'POST /api/containers/:id/action': held(g, { body: {} }) } });
  await btn('web', 'Stop').trigger('click');
  await flush(1);
  assert.ok(confirmModal());
  assert.equal(confirmModal().getAttribute('role'), 'alertdialog');
  assert.match(confirmModal().textContent, /want to\s*stop\s*this container/);
  assert.equal(document.activeElement, byText(confirmModal(), 'button', 'Cancel').element, 'focus starts on the safe choice');
  const confirm = byText(confirmModal(), 'button', 'Confirm stop');
  confirm.element.click();
  await flush(1);
  assert.equal(confirmModal(), null, 'the dialog closes immediately');
  assert.match(document.body.textContent, /Processing Action/);
  assert.equal(actionCalls().length, 1);
  g.release();
  await flush();
  const [call] = actionCalls();
  assert.equal(call.path, '/api/containers/aaaaaaaaaaaa1111/action');
  assert.deepEqual(call.body, { action: 'stop' });
  assert.deepEqual(toast(), { title: 'Success', message: 'Action stop executed.', type: 'success' });
  assert.equal(api.callsTo('GET', '/api/containers').length, 2, 'list is refreshed');
  assert.ok(!document.body.textContent.includes('Processing Action'));
});

test('cancelling, Escape and a backdrop click never send an action; remove maps to the remove action', async () => {
  await mountTable({ routes: { 'POST /api/containers/:id/action': { body: {} } } });
  await btn('web', 'Restart').trigger('click');
  await flush(1);
  await byText(confirmModal(), 'button', 'Cancel').trigger('click');
  assert.equal(confirmModal(), null);
  await btn('web', 'Restart').trigger('click');
  await flush(1);
  key(confirmModal(), 'Escape');
  await flush(1);
  assert.equal(confirmModal(), null);
  await btn('web', 'Restart').trigger('click');
  await flush(1);
  confirmModal().parentElement.click();
  await flush(1);
  assert.equal(confirmModal(), null);
  assert.equal(actionCalls().length, 0, 'nothing sent without confirmation');

  await btn('web', 'Remove').trigger('click');
  await flush(1);
  assert.ok(confirmModal().querySelector('.modal-icon.error'));
  byText(confirmModal(), 'button', 'Confirm remove').element.click();
  await flush();
  assert.deepEqual(actionCalls()[0].body, { action: 'remove' });
});

test('action failures are toasted: 403 body, fallback and network', async () => {
  await mountTable({ routes: { 'POST /api/containers/:id/action': { status: 403, body: { error: 'You may not stop this container' } } } });
  await btn('web', 'Stop').trigger('click');
  await flush(1);
  byText(confirmModal(), 'button', 'Confirm stop').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Error', message: 'You may not stop this container', type: 'error' });
  assert.equal(api.callsTo('GET', '/api/containers').length, 1, 'no reload after failure');

  api.restore();
  api = mockApi({ 'POST /api/containers/:id/action': { status: 500, text: 'x' } });
  await btn('web', 'Stop').trigger('click');
  await flush(1);
  byText(confirmModal(), 'button', 'Confirm stop').element.click();
  await flush();
  assert.equal(toast().message, 'Container action failed.');

  api.restore();
  api = mockApi({ 'POST /api/containers/:id/action': { networkError: true } });
  await btn('web', 'Stop').trigger('click');
  await flush(1);
  byText(confirmModal(), 'button', 'Confirm stop').element.click();
  await flush();
  assert.equal(toast().message, 'Container action failed. The server could not be reached.');
});

test('opening a container, its logs or shell navigates; remote summary-only rows explain why they cannot', async () => {
  await mountTable();
  await rowOf('web').get('.name-cell').trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.path, '/containers/aaaaaaaaaaaa1111');
  await router.push('/');
  await rowOf('db').get('.name-cell').trigger('keydown', { key: 'Enter' });
  await flush();
  assert.equal(router.currentRoute.value.path, '/containers/bbbbbbbbbbbb2222');
  await router.push('/');
  await rowOf('db').get('.name-cell').trigger('keydown', { key: ' ' });
  await flush();
  assert.equal(router.currentRoute.value.path, '/containers/bbbbbbbbbbbb2222');
  await router.push('/');
  await btn('web', 'View logs').trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.path, '/logs');
  assert.deepEqual(router.currentRoute.value.query, { c: 'aaaaaaaaaaaa1111' });
  await router.push('/');
  await btn('web', 'Open shell').trigger('click');
  await flush();
  assert.equal(router.currentRoute.value.path, '/shell');
  await router.push('/');
  await rowOf('remote-api').get('.name-cell').trigger('click');
  assert.equal(router.currentRoute.value.path, '/', 'remote inspection is not available');
  assert.deepEqual(toast(), { title: 'Remote workload', message: 'Detailed inspection for node-b is not available yet.', type: 'info' });
});

test('hub mode adds a node column and inline stats appear for local running containers only', async () => {
  sharedState.deploymentMode = 'hub';
  sharedState.localNodeId = 'hub-1';
  await mountTable({ props: { showInlineStats: true } });
  assert.ok(header('Node'));
  assert.equal(rowOf('web').get('.node-badge').text(), 'hub-1', 'local rows show the local node id');
  assert.equal(rowOf('remote-api').get('.node-badge').text(), 'node-b');
  assert.ok(rowOf('remote-api').get('.node-badge').classes().includes('remote'));
  assert.match(rowOf('web').get('.inline-stats').text(), /CPU 12\.3%/);
  assert.match(rowOf('web').get('.inline-stats').text(), /1MB/);
  assert.equal(rowOf('db').find('.inline-stats').exists(), false, 'stopped containers have no live stats');
  assert.equal(rowOf('remote-api').get('.remote-summary').text(), 'Summary only');
});

// ---- bulk operations ----

const selectRows = async (...nm) => {
  for (const n of nm) await wrap(rowOf(n).get('input[type="checkbox"]').element).setValue(true);
};
const bulkButton = (label) => byText(wrapper.element, '.ux-bulk-btn', label);
const bulkRoutes = (over = {}) => ({
  'POST /api/operations/:op/run': (req) => ({ body: req.json.dry_run ? { plan: `would act on ${req.json.params.container}` } : { result: { message: 'ok' } } }),
  ...over,
});

test('bulk bar buttons follow the user rights', async () => {
  await mountTable();
  await selectRows('web');
  for (const l of ['Start', 'Stop', 'Restart', 'Remove', 'Clear']) assert.ok(bulkButton(l), l);
  wrapper.unmount();
  wrapper = null;
  api.restore();

  sharedState.envStartPermission = true;
  await mountTable({ user: restricted });
  await selectRows('web');
  assert.ok(bulkButton('Start'));
  assert.equal(bulkButton('Stop'), undefined);
  assert.equal(bulkButton('Restart'), undefined);
  assert.equal(bulkButton('Remove'), undefined);
  assert.ok(bulkButton('Clear'));
});

test('a bulk stop dry-runs every eligible container, asks for confirmation with the plan, then runs them', async () => {
  await mountTable({ routes: bulkRoutes() });
  await selectRows('web', 'db', 'lighthouse');
  await bulkButton('Stop').trigger('click');
  await flush();
  const dry = opsCalls();
  assert.deepEqual(dry.map((c) => [c.path, c.json]), [
    ['/api/operations/container.stop/run', { params: { container: 'web' }, dry_run: true }],
  ], 'only running, non-platform containers are dry-run');
  assert.equal(confirmState.open, true);
  assert.equal(confirmState.title, 'Confirm Bulk STOP');
  assert.equal(confirmState.variant, 'warning');
  assert.equal(confirmState.requireTyped, '');
  assert.deepEqual(confirmState.details, ['would act on web', 'Skipped 2 container(s) (ineligible or protected).']);
  assert.match(confirmState.message, /Run "stop" on 1 container/);
  resolveConfirm(true);
  await flush();
  const real = opsCalls().filter((c) => c.json.dry_run === false);
  assert.equal(real.length, 1);
  assert.deepEqual(real[0].json, { params: { container: 'web' }, dry_run: false });
  assert.deepEqual(toast(), { title: 'Bulk operation complete', message: 'stop: 1 succeeded.', type: 'success' });
  assert.equal(wrapper.find('.ux-bulk-bar').exists(), false, 'selection is cleared');
  assert.equal(api.callsTo('GET', '/api/containers').length, 2);
  assert.equal(wrapper.emitted('updated').length, 1);
});

test('declining the bulk confirmation runs nothing and keeps the selection', async () => {
  await mountTable({ routes: bulkRoutes() });
  await selectRows('web');
  await bulkButton('Restart').trigger('click');
  await flush();
  assert.equal(confirmState.variant, 'default');
  resolveConfirm(false);
  await flush();
  assert.equal(opsCalls().filter((c) => c.json.dry_run === false).length, 0, 'cancel => nothing executed');
  assert.equal(wrapper.get('.ux-bulk-count').text(), '1 selected');
  assert.equal(wrapper.emitted('updated'), undefined);
  assert.equal(bulkButton('Restart').disabled, false);
});

test('bulk remove is forced with a typed DELETE confirmation and the danger style', async () => {
  await mountTable({ routes: bulkRoutes() });
  await selectRows('db');
  await bulkButton('Remove').trigger('click');
  await flush();
  assert.equal(confirmState.variant, 'danger');
  assert.equal(confirmState.requireTyped, 'DELETE');
  assert.equal(confirmState.title, 'Confirm Bulk REMOVE');
  assert.deepEqual(opsCalls()[0].json, { params: { container: 'db', force: 'true' }, dry_run: true });
  resolveConfirm(true);
  await flush();
  assert.equal(opsCalls().at(-1).path, '/api/operations/container.remove/run');
  assert.equal(opsCalls().at(-1).json.params.force, 'true');
});

test('partial bulk failures are reported and a dry-run failure is shown in the plan', async () => {
  await mountTable({
    routes: bulkRoutes({
      'POST /api/operations/:op/run': (req) => {
        if (req.json.dry_run) return req.json.params.container === 'web' ? { status: 403, body: { error: 'policy denied' } } : { body: { plan: 'ok plan' } };
        return req.json.params.container === 'web' ? { status: 500, body: { error: 'boom' } } : { body: {} };
      },
    }),
  });
  await selectRows('web', 'lighthouse');
  await bulkButton('Restart').trigger('click');
  await flush();
  assert.ok(confirmState.details.includes('web: policy denied'));
  assert.ok(confirmState.details.includes('ok plan'));
  resolveConfirm(true);
  await flush();
  assert.deepEqual(toast(), { title: 'Bulk operation partial', message: '1 succeeded, 1 failed.', type: 'warning' });
});

test('when nothing selected is eligible, a warning is shown and nothing is sent', async () => {
  await mountTable({ routes: bulkRoutes() });
  await selectRows('lighthouse', 'db');
  await bulkButton('Stop').trigger('click');
  await flush();
  assert.deepEqual(toast(), { title: 'No eligible containers', message: 'None of the selected containers can run "stop".', type: 'warning' });
  assert.equal(opsCalls().length, 0);
  assert.equal(confirmState.open, false);
});

test('the bulk bar is locked while a bulk run is in progress', async () => {
  const g = gate();
  await mountTable({ routes: { 'POST /api/operations/:op/run': held(g, { body: { plan: 'p' } }) } });
  await selectRows('web');
  bulkButton('Stop').element.click();
  await flush(1);
  assert.equal(bulkButton('Stop').disabled, true);
  assert.equal(bulkButton('Clear').disabled, true);
  assert.match(document.body.textContent, /Processing Action/);
  g.release();
  await flush();
  resolveConfirm(false);
});

// ---- image updates ----

const updates = { web: { update_available: true, semver_jump: 'minor', new_digest: 'sha256:new', release_notes_url: 'https://example.com/notes' }, lighthouse: { update_available: true, semver_jump: 'major' } };

test('update badges show per container; Update is offered only to users who may start non-platform local containers', async () => {
  await mountTable({ props: { updatesByContainer: { ...updates, bbbbbbbbbbbb: { update_available: true, semver_jump: 'patch' }, 'remote-api': { update_available: true } } } });
  assert.equal(rowOf('web').get('.update-badge').text(), 'Minor update');
  assert.ok(rowOf('web').get('.update-badge').classes().includes('warning'));
  assert.equal(rowOf('web').get('.update-notes-link').attributes('href'), 'https://example.com/notes');
  assert.equal(rowOf('db').get('.update-badge').text(), 'Patch update', 'matched by the short id too');
  assert.equal(rowOf('lighthouse').get('.update-badge').text(), 'Major update');
  assert.ok(rowOf('web').find('.update-apply-btn').exists());
  assert.equal(rowOf('lighthouse').find('.update-apply-btn').exists(), false, 'the platform cannot be updated from here');
  assert.equal(rowOf('remote-api').find('.update-apply-btn').exists(), false);
  assert.equal(rowOf('cache')?.find('.update-badge').exists() ?? false, false);
  wrapper.unmount();
  wrapper = null;
  api.restore();

  await mountTable({ user: { id: 4, is_admin: false }, props: { updatesByContainer: updates } });
  assert.ok(rowOf('web').find('.update-badge').exists());
  assert.equal(rowOf('web').find('.update-apply-btn').exists(), false, 'no start right => no Update button');
});

test('Update runs a dry-run first and shows the plan; Confirm Update applies it for real, toasts, reloads and emits updated', async () => {
  const g = gate();
  await mountTable({
    props: { updatesByContainer: updates },
    routes: {
      'POST /api/updates/apply': (req) => (req.json.dry_run
        ? { body: { plan: 'pull nginx and recreate web', findings: [{ severity: 'warn', message: 'volume mounted' }] } }
        : held(g, { body: { status: 'updated', message: 'web is now on the new image' } })()),
    },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  const dry = api.callsTo('POST', '/api/updates/apply')[0];
  assert.deepEqual(dry.json, { subject: 'web', digest: 'sha256:new', dry_run: true });
  assert.match(updateModal().textContent, /Confirm Image Update: web/);
  assert.match(updateModal().textContent, /pull nginx and recreate web/);
  assert.match(updateModal().textContent, /\[warn\]\s*volume mounted/);
  assert.equal(byText(updateModal(), 'button', 'Override'), undefined);

  const confirm = byText(updateModal(), 'button', 'Confirm Update');
  confirm.element.click();
  await flush(1);
  assert.equal(byText(updateModal(), 'button', 'Updating…').disabled, true);
  assert.equal(byText(updateModal(), 'button', 'Cancel').disabled, true);
  key(updateModal(), 'Escape');
  await flush(1);
  assert.ok(updateModal(), 'cannot be dismissed while applying');
  g.release();
  await flush();
  const real = api.callsTo('POST', '/api/updates/apply')[1];
  assert.deepEqual(real.json, { subject: 'web', digest: 'sha256:new', dry_run: false, force: false });
  assert.deepEqual(toast(), { title: 'Container updated', message: 'web is now on the new image', type: 'success' });
  assert.equal(updateModal(), null);
  assert.equal(api.callsTo('GET', '/api/containers').length, 2);
  assert.equal(wrapper.emitted('updated').length, 1);
});

test('a rolled-back update raises a warning toast', async () => {
  await mountTable({
    props: { updatesByContainer: updates },
    routes: { 'POST /api/updates/apply': (req) => (req.json.dry_run ? { body: { plan: 'p' } } : { body: { status: 'rolled_back', message: 'health check failed' } }) },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  byText(updateModal(), 'button', 'Confirm Update').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Update rolled back', message: 'health check failed', type: 'warning' });
});

test('a blocked dry-run shows the reason; only admins can override an overridable block', async () => {
  const blocked = { body: { plan: 'p', findings: [{ severity: 'block', message: 'tag is pinned', overridable: true }], run: { status: 'blocked', message: 'Blocked: tag is pinned' } } };
  await mountTable({
    props: { updatesByContainer: updates },
    routes: { 'POST /api/updates/apply': (req) => (req.json.dry_run ? blocked : { body: { status: 'updated', message: 'forced' } }) },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  assert.match(updateModal().querySelector('.update-modal-box.error').textContent, /Blocked: tag is pinned/);
  const override = byText(updateModal(), 'button', 'Override');
  assert.ok(override);
  override.element.click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/updates/apply')[1].json.force, true);
  wrapper.unmount();
  wrapper = null;
  api.restore();

  sharedState.envStartPermission = true;
  await mountTable({
    user: restricted,
    props: { updatesByContainer: updates },
    routes: { 'POST /api/updates/apply': blocked },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  assert.ok(updateModal().querySelector('.update-modal-box.error'));
  assert.equal(byText(updateModal(), 'button', 'Override'), undefined, 'non-admins cannot override a block');
});

test('update failures are shown inside the dialog: dry-run error, apply error, and network failure', async () => {
  await mountTable({
    props: { updatesByContainer: updates },
    routes: { 'POST /api/updates/apply': { status: 403, body: { error: 'updates are disabled for this container' } } },
  });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  assert.equal(updateModal().querySelector('.update-modal-box.error').textContent.trim(), 'updates are disabled for this container');

  api.restore();
  api = mockApi({ 'POST /api/updates/apply': { status: 500, body: { error: 'registry unreachable' } } });
  byText(updateModal(), 'button', 'Confirm Update').element.click();
  await flush();
  assert.equal(updateModal().querySelector('.update-modal-box.error').textContent.trim(), 'registry unreachable');
  assert.equal(wrapper.emitted('updated'), undefined);

  api.restore();
  api = mockApi({ 'POST /api/updates/apply': { networkError: true } });
  byText(updateModal(), 'button', 'Confirm Update').element.click();
  await flush();
  assert.equal(updateModal().querySelector('.update-modal-box.error').textContent.trim(), 'The server is unreachable.');
  await byText(updateModal(), 'button', 'Cancel').trigger('click');
  assert.equal(updateModal(), null);
});

test('Cancel and Escape close the update dialog without applying', async () => {
  await mountTable({ props: { updatesByContainer: updates }, routes: { 'POST /api/updates/apply': { body: { plan: 'p' } } } });
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  await byText(updateModal(), 'button', 'Cancel').trigger('click');
  assert.equal(updateModal(), null);
  await rowOf('web').get('.update-apply-btn').trigger('click');
  await flush();
  key(updateModal(), 'Escape');
  await flush();
  assert.equal(updateModal(), null);
  assert.equal(api.callsTo('POST', '/api/updates/apply').every((c) => c.json.dry_run === true), true);
});

// ---- lifecycle ----

test('the list is polled every 8 seconds and polling and the document listener stop on unmount', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  try {
    await mountTable();
    assert.equal(api.callsTo('GET', '/api/containers').length, 1);
    t.mock.timers.tick(8000);
    await flush();
    assert.equal(api.callsTo('GET', '/api/containers').length, 2);
    wrapper.unmount();
    wrapper = null;
    t.mock.timers.tick(30000);
    await flush();
    assert.equal(api.callsTo('GET', '/api/containers').length, 2, 'no polling after unmount');
  } finally {
    t.mock.timers.reset();
  }
});

test('a failing list request leaves the table empty without breaking it', async () => {
  await mountTable({ routes: { 'GET /api/containers': { networkError: true } } });
  assert.equal(rows().length, 0);
  assert.equal(wrapper.get('.empty-title').text(), 'No containers found');
});
