import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import ProjectsView from '../../../src/features/access/ProjectsView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  sharedState.deploymentMode = 'standalone';
  resetState();
});

const admin = { id: 1, username: 'root', is_admin: true };
const viewer = { id: 2, username: 'bob', is_admin: false };

const projects = () => [
  {
    id: 4,
    name: 'shop',
    description: 'Online shop',
    tier: 'critical',
    owner_team: 'Platform',
    auto_discovered: true,
    counts: { total: 3, running: 2, stopped: 1 },
    environments: { prod: 2, staging: 1 },
    nodes: ['edge-1', 'edge-2'],
    runbook_url: 'https://wiki.example.com/shop',
    repo_url: 'javascript:alert(1)',
    dashboard_url: 'https://grafana.example.com/d/shop',
    has_runbook: true,
  },
  { id: 5, name: 'blog', description: '', tier: '', owner_team: '', counts: { total: 0 }, environments: { dev: 1 }, has_runbook: true },
  { id: 6, name: 'wiki', counts: { total: 1, running: 1 }, environments: {}, has_runbook: false },
];
const detail = (over = {}) => ({
  project: { id: 4, name: 'shop', runbook_markdown: 'Call Bob first' },
  containers: [
    { id: 'c1', name: 'shop-web', image: 'nginx:1', state: 'running', environment: 'prod', node_id: 'edge-1', owner_team: 'Platform', source: 'label' },
    { id: 'c 2', name: 'shop-db', image: 'postgres:16', state: 'exited', environment: 'staging', node_id: '', owner_team: '', source: 'none' },
    { id: 'c3', name: 'shop-misc', image: 'busybox', state: 'running', environment: '', node_id: '', owner_team: 'Ops', source: 'assignment' },
  ],
  truncated: false,
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/projects': { body: { projects: projects(), unassigned: 2, partial: false } },
    'GET /api/projects/:id': { body: detail() },
    'GET /api/admin/access/settings': { body: { env_from_name_suffix: false } },
    ...over,
  };
}

async function mountView(user = admin, path = '/projects') {
  signIn(user);
  const mounted = await mountWithRouter(ProjectsView, { path, routes: [{ path: '/containers/:id', component: { render: () => null } }] });
  wrapper = mounted.wrapper;
  return mounted;
}

const card = (name) => $$(wrapper, 'article').find((a) => $(a, '.acc-project-name').textContent.includes(name));
const dialogs = () => [...document.body.querySelectorAll('[role="dialog"]')];

test('renders a card per project with tier, owner, counts, environments and links, and the project count', async () => {
  api = mockApi(routes());
  await mountView();
  assert.equal(api.callsTo('GET', '/api/projects').length, 1);
  assert.match($(wrapper, 'h1').textContent, /3 projects/);
  assert.equal($$(wrapper, 'article').length, 3);
  const shop = card('shop');
  assert.match($(shop, '.acc-project-name').textContent, /Critical/);
  assert.ok($(shop, '.badge-error'));
  assert.match(shop.textContent, /Online shop/);
  assert.match(shop.textContent, /Platform/);
  assert.match(shop.textContent, /2 running, 1 stopped/);
  assert.deepEqual($$(shop, '[role="listitem"]').map((c) => c.textContent.replace(/\s+/g, ' ').trim()), ['Production 2', 'Staging 1']);
  const links = $$(shop, '.acc-links a');
  assert.deepEqual(links.map((a) => a.textContent), ['Runbook \u2197', 'Dashboard \u2197'], 'the javascript: link is dropped');
  assert.ok(links.every((a) => a.getAttribute('rel') === 'noopener noreferrer' && a.getAttribute('target') === '_blank'));
  assert.match(card('blog').textContent, /No container(s)? visible/);
  assert.match(card('blog').textContent, /Runbook notes below/);
  assert.match(card('wiki').textContent, /No runbook yet/);
  assert.doesNotMatch(shop.textContent, /Nodes/, 'nodes are only shown on a hub');
  assert.match(wrapper.text(), /2 visible containers do not belong to any project/);
});

test('singular wording for one unassigned container and a banner when nodes did not answer', async () => {
  api = mockApi(routes({ 'GET /api/projects': { body: { projects: projects(), unassigned: 1, partial: true, unavailable_nodes: ['edge-9'] } } }));
  await mountView();
  assert.match(wrapper.text(), /1 visible container does not belong to any project/);
  assert.match($(wrapper, '.acc-banner[role="status"]').textContent, /edge-9/);
});

test('on a hub the nodes of each project are listed', async () => {
  sharedState.deploymentMode = 'hub';
  api = mockApi(routes());
  await mountView();
  assert.match(card('shop').textContent, /edge-1, edge-2/);
});

test('shows a loading state, then errors with a working Try again (403, 500, network)', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/projects': async () => { await gate.promise; return { body: { projects: [] } }; } }));
  await mountView();
  assert.match($(wrapper, '.acc-state[role="status"]').textContent, /Loading projects/);
  assert.equal(buttonByText(wrapper, 'Loading').disabled, true);
  gate.release();
  await flush();
  wrapper.unmount();
  api.restore();

  let fail = true;
  api = mockApi(routes({ 'GET /api/projects': () => (fail ? { status: 500, body: { error: 'inventory unavailable' } } : { body: { projects: projects() } }) }));
  await mountView();
  assert.match($(wrapper, '[role="alert"]').textContent, /Could not load projects/);
  assert.match($(wrapper, '[role="alert"]').textContent, /inventory unavailable/);
  assert.equal($(wrapper, 'h1 .badge'), null, 'no count while failing');
  fail = false;
  buttonByText(wrapper, 'Try again').click();
  await flush();
  assert.equal($$(wrapper, 'article').length, 3);
  wrapper.unmount();
  api.restore();

  for (const reply of [{ status: 403, body: { error: 'Forbidden' } }, { networkError: true }]) {
    api = mockApi(routes({ 'GET /api/projects': reply }));
    await mountView();
    assert.ok($(wrapper, '[role="alert"]'));
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('the empty state differs for administrators and everyone else', async () => {
  api = mockApi(routes({ 'GET /api/projects': { body: { projects: [], unassigned: 0 } } }));
  await mountView(admin);
  assert.match(wrapper.text(), /No projects yet/);
  assert.match(wrapper.text(), /You can also create one by hand/);
  assert.equal($(wrapper, '#project-search'), null);
  wrapper.unmount();

  await mountView(viewer);
  assert.match(wrapper.text(), /Ask an administrator if you expected one/);
});

test('search narrows by name, team and tier; the environment chips filter and toggle; empty results are explained', async () => {
  api = mockApi(routes());
  await mountView();
  const search = $(wrapper, '#project-search');
  setValue(search, 'platform');
  await flush();
  assert.deepEqual($$(wrapper, '.acc-project-name').map((n) => n.textContent.trim().split(/\s/)[0]), ['shop']);
  setValue(search, 'nothing-like-this');
  await flush();
  assert.match(wrapper.text(), /No project matches/);
  setValue(search, '');
  await flush();

  buttonByText(wrapper, 'Development').click();
  await flush();
  assert.deepEqual($$(wrapper, '.acc-project-name').map((n) => n.textContent.trim()), ['blog']);
  assert.equal(buttonByText(wrapper, 'Development').getAttribute('aria-pressed'), 'true');
  buttonByText(wrapper, 'Development').click();
  await flush();
  assert.equal($$(wrapper, 'article').length, 3, 'clicking the active chip clears it');
  buttonByText(wrapper, 'Production').click();
  buttonByText(wrapper, 'All environments').click();
  await flush();
  assert.equal($$(wrapper, 'article').length, 3);
});

test('an environment filter whose environment vanished after a refresh is dropped', async () => {
  let list = projects();
  api = mockApi(routes({ 'GET /api/projects': () => ({ body: { projects: list } }) }));
  await mountView();
  buttonByText(wrapper, 'Development').click();
  await flush();
  assert.equal($$(wrapper, 'article').length, 1);
  list = projects().filter((p) => p.id !== 5);
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal($$(wrapper, 'article').length, 2, 'all projects are shown again');
});

test('non-administrators see no management controls', async () => {
  api = mockApi(routes());
  await mountView(viewer);
  assert.equal(buttonByText(wrapper, 'New project'), undefined);
  assert.equal($(wrapper, '[aria-label="Edit project shop"]'), null);
  assert.equal($(wrapper, '[aria-label="Delete project shop"]'), null);
  assert.equal($(wrapper, '#project-guess-env'), null);
  assert.equal(api.callsTo('GET', '/api/admin/access/settings').length, 0);
  assert.doesNotMatch(wrapper.text(), /auto-discovered/);
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  assert.equal($(wrapper, '[aria-label="Change ownership of shop-web"]'), null);
});

test('administrators see the auto-discovered badge and the management buttons', async () => {
  api = mockApi(routes());
  await mountView(admin);
  assert.match(card('shop').textContent, /auto-discovered/);
  assert.ok($(wrapper, '[aria-label="Edit project shop"]'));
  assert.ok($(wrapper, '[aria-label="Delete project shop"]'));
  assert.ok(buttonByText(wrapper, 'New project'));
});

test('the environment-guessing setting reflects the server and saving it reloads the projects', async () => {
  api = mockApi(routes({ 'PUT /api/admin/access/settings': { body: {} } }));
  await mountView();
  const box = $(wrapper, '#project-guess-env');
  assert.equal(box.checked, false);
  box.checked = true;
  box.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.deepEqual(api.callsTo('PUT', '/api/admin/access/settings')[0].json, { env_from_name_suffix: true });
  assert.equal($(wrapper, '#project-guess-env').checked, true);
  assert.equal(api.callsTo('GET', '/api/projects').length, 2);
});

test('a failed settings save puts the checkbox back and shows the error', async () => {
  api = mockApi(routes({ 'PUT /api/admin/access/settings': { status: 403, body: { error: 'Administrator access required' } } }));
  await mountView();
  const box = $(wrapper, '#project-guess-env');
  box.checked = true;
  box.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.equal($(wrapper, '#project-guess-env').checked, false);
  assert.equal($(wrapper, '.acc-setting [role="alert"]').textContent.trim(), 'Administrator access required');
  assert.equal(api.callsTo('GET', '/api/projects').length, 1, 'no reload after a failure');
});

test('the settings toggle is disabled while saving', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'PUT /api/admin/access/settings': async () => { await gate.promise; return { body: {} }; } }));
  await mountView();
  const box = $(wrapper, '#project-guess-env');
  box.checked = true;
  box.dispatchEvent(new Event('change', { bubbles: true }));
  await flush(1);
  assert.equal($(wrapper, '#project-guess-env').disabled, true);
  gate.release();
  await flush();
  assert.equal($(wrapper, '#project-guess-env').disabled, false);
});

test('the settings checkbox is absent when the settings could not be loaded', async () => {
  api = mockApi(routes({ 'GET /api/admin/access/settings': { status: 500, body: { error: 'x' } } }));
  await mountView();
  assert.equal($(wrapper, '#project-guess-env'), null);
});

test('Show containers loads the project detail, groups containers by environment and links to each container', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/projects/:id': async () => { await gate.promise; return { body: detail() }; } }));
  await mountView();
  const toggle = () => buttonByText(card('shop'), 'containers');
  assert.equal(toggle().getAttribute('aria-expanded'), 'false');
  toggle().click();
  await flush(1);
  assert.match(card('shop').textContent, /Loading containers/);
  assert.equal(toggle().getAttribute('aria-expanded'), 'true');
  gate.release();
  await flush();
  const groups = $$(card('shop'), '.acc-env-group');
  assert.deepEqual(groups.map((g) => $(g, 'h3').textContent.replace(/\s+/g, ' ').trim()), ['Production1 container', 'Staging1 container', 'No environment1 container']);
  assert.equal($(card('shop'), 'details summary').textContent, 'Runbook notes');
  assert.equal($(card('shop'), 'details pre').textContent, 'Call Bob first');
  const link = $(groups[1], 'a');
  assert.equal(link.textContent, 'shop-db');
  assert.equal(link.getAttribute('href'), '/containers/c%202', 'ids are URL-encoded');
  assert.ok($(groups[0], '.badge-success'));
  assert.equal(api.callsTo('GET', '/api/projects/4').length, 1);
  assert.equal($(groups[0], 'thead th:nth-child(4)').textContent.trim(), 'Owner', 'no Node column outside a hub');

  toggle().click();
  await flush();
  assert.equal($(card('shop'), '.acc-project-body'), null);
  assert.equal(toggle().textContent.trim(), 'Show containers');
});

test('on a hub the detail table has a Node column', async () => {
  sharedState.deploymentMode = 'hub';
  api = mockApi(routes());
  await mountView(viewer);
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  assert.deepEqual($$(card('shop'), 'thead th').slice(0, 5).map((th) => th.textContent.trim()), ['Container', 'Image', 'State', 'Node', 'Owner']);
  assert.match($$(card('shop'), 'tbody tr')[0].textContent, /edge-1/);
});

test('detail notes: truncated lists, nothing visible, and the detail error with Try again', async () => {
  let reply = { body: detail({ truncated: true }) };
  api = mockApi(routes({ 'GET /api/projects/:id': () => reply }));
  await mountView();
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  assert.match(card('shop').textContent, /Only the first containers are listed here/);
  buttonByText(card('shop'), 'Hide containers').click();
  await flush();

  reply = { body: detail({ containers: null, project: { id: 4, name: 'shop' } }) };
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  assert.match(card('shop').textContent, /No container of this project is visible to you/);
  assert.equal($(card('shop'), 'details'), null, 'no notes, no runbook section');
  buttonByText(card('shop'), 'Hide containers').click();
  await flush();

  reply = { status: 404, body: { error: 'Project not found' } };
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  assert.match($(card('shop'), '.acc-error[role="alert"]').textContent, /Project not found/);
  reply = { body: detail() };
  buttonByText(card('shop'), 'Try again').click();
  await flush();
  assert.equal($$(card('shop'), '.acc-env-group').length, 3);
});

test('closing a card while its containers load never reopens it', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/projects/:id': async () => { await gate.promise; return { body: detail() }; } }));
  await mountView();
  buttonByText(card('shop'), 'Show containers').click();
  await flush(1);
  buttonByText(card('shop'), 'Hide containers').click();
  await flush();
  gate.release();
  await flush();
  assert.equal($(card('shop'), '.acc-project-body'), null);
});

test('Refresh reloads the projects and refreshes the details that are open', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(api.callsTo('GET', '/api/projects').length, 2);
  assert.equal(api.callsTo('GET', '/api/projects/4').length, 2);
  assert.equal($$(card('shop'), '.acc-env-group').length, 3, 'the open card stays open without flashing a loading state');
});

test('an open card whose project disappeared on refresh is closed', async () => {
  let list = projects();
  api = mockApi(routes({ 'GET /api/projects': () => ({ body: { projects: list } }) }));
  await mountView();
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  list = list.filter((p) => p.id !== 4);
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(card('shop'), undefined);
  assert.equal($$(wrapper, 'article').length, 2);
});

test('/projects?project=ID opens that project\'s containers; an unknown or invalid id is ignored', async () => {
  api = mockApi(routes());
  await mountView(admin, '/projects?project=4');
  assert.equal($$(card('shop'), '.acc-env-group').length, 3);
  assert.equal(api.callsTo('GET', '/api/projects/4').length, 1);
  wrapper.unmount();
  api.restore();

  for (const query of ['?project=999', '?project=abc', '']) {
    api = mockApi(routes());
    await mountView(admin, `/projects${query}`);
    assert.equal($$(wrapper, '.acc-project-body').length, 0, query);
    assert.equal(api.callsTo('GET', '/api/projects/4').length, 0);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('New project opens the form; saving it closes the dialog and reloads the list', async () => {
  api = mockApi(routes({ 'GET /api/admin/teams': { body: [] }, 'POST /api/projects': { status: 201, body: { id: 9, name: 'fresh' } } }));
  await mountView();
  buttonByText(wrapper, 'New project').click();
  await flush();
  assert.equal(dialogs().length, 1);
  assert.match(dialogs()[0].querySelector('h2').textContent, /New project/);
  setValue(document.getElementById('pf-name'), 'fresh');
  submit(dialogs()[0].querySelector('form'));
  await flush();
  assert.equal(api.callsTo('POST', '/api/projects')[0].json.name, 'fresh');
  assert.equal(dialogs().length, 0);
  assert.equal(api.callsTo('GET', '/api/projects').length, 2);
});

test('Edit opens the form for that project; Cancel changes nothing', async () => {
  api = mockApi(routes({ 'GET /api/admin/teams': { body: [] } }));
  await mountView();
  $(wrapper, '[aria-label="Edit project shop"]').click();
  await flush();
  assert.match(dialogs()[0].querySelector('h2').textContent, /Edit shop/);
  assert.equal(api.callsTo('GET', '/api/projects/4').length, 1, 'the full project is loaded for editing');
  buttonByText(dialogs()[0], 'Cancel').click();
  await flush();
  assert.equal(dialogs().length, 0);
  assert.equal(api.calls.filter((c) => c.method !== 'GET').length, 0);
});

test('Delete asks for confirmation; Cancel sends nothing; Confirm deletes, toasts and reloads', async () => {
  api = mockApi(routes({ 'DELETE /api/projects/:id': { status: 204 } }));
  await mountView();
  $(wrapper, '[aria-label="Delete project shop"]').click();
  await flush();
  assert.match(dialogs()[0].querySelector('h2').textContent, /Delete shop\?/);
  buttonByText(dialogs()[0], 'Cancel').click();
  await flush();
  assert.equal(dialogs().length, 0);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);

  $(wrapper, '[aria-label="Delete project shop"]').click();
  await flush();
  buttonByText(dialogs()[0], 'Delete project').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/projects/4').length, 1);
  assert.equal(sharedState.toast.title, 'Project deleted');
  assert.equal(sharedState.toast.message, 'shop');
  assert.equal(dialogs().length, 0);
  assert.equal(api.callsTo('GET', '/api/projects').length, 2);
});

test('a failed delete keeps the dialog open with the error; Escape closes it; a second click is ignored while deleting', async () => {
  const gate = deferred();
  let reply = { status: 409, body: { error: 'Project is still referenced' } };
  api = mockApi(routes({ 'DELETE /api/projects/:id': async () => { await gate.promise; return reply; } }));
  await mountView();
  $(wrapper, '[aria-label="Delete project shop"]').click();
  await flush();
  buttonByText(dialogs()[0], 'Delete project').click();
  await flush(1);
  assert.equal(buttonByText(dialogs()[0], 'Deleting').disabled, true);
  assert.equal(buttonByText(dialogs()[0], 'Cancel').disabled, true);
  buttonByText(dialogs()[0], 'Deleting').click();
  dialogs()[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(dialogs().length, 1, 'cannot be dismissed while the request runs');
  gate.release();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/projects/4').length, 1);
  assert.equal(dialogs()[0].querySelector('[role="alert"]').textContent.trim(), 'Project is still referenced');
  assert.equal(api.callsTo('GET', '/api/projects').length, 1);
  dialogs()[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await flush();
  assert.equal(dialogs().length, 0);
});

test('Assign opens the ownership dialog for that container and reloads after saving', async () => {
  api = mockApi(routes({
    'GET /api/resources/ownership': { body: { ownership: { project: '', environment: '', owner_team: '', source: 'none', sources: {} } } },
    'GET /api/admin/teams': { body: [] },
    'PUT /api/resources/assignment': { body: {} },
  }));
  sharedState.deploymentMode = 'hub';
  await mountView();
  buttonByText(card('shop'), 'Show containers').click();
  await flush();
  $(wrapper, '[aria-label="Change ownership of shop-web"]').click();
  await flush();
  assert.match(dialogs()[0].querySelector('h2').textContent, /Ownership of shop-web/);
  assert.deepEqual(api.callsTo('GET', '/api/resources/ownership')[0].query, { kind: 'container', name: 'shop-web', node_id: 'edge-1' });
  submit(dialogs()[0].querySelector('form'));
  await flush();
  assert.equal(dialogs().length, 0);
  assert.equal(api.callsTo('GET', '/api/projects').length, 3, "the page, the dialog's project picker, and the reload after saving");
});
