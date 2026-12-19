import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import OwnershipCard from '../../../src/features/access/OwnershipCard.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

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

const ownership = (over = {}) => ({ project: 'shop', project_id: 4, environment: 'prod', owner_team: 'Platform', owner_team_id: 7, source: 'label', sources: { project: 'label', environment: 'label', owner: 'label' }, ...over });
const projectLink = () => ({ id: 4, runbook_url: 'https://wiki.example.com/shop', repo_url: 'https://git.example.com/shop', dashboard_url: 'javascript:alert(1)' });

async function mountCard(props = { container: { name: 'web-1' } }, user = { id: 2, username: 'bob', is_admin: false }) {
  signIn(user);
  const mounted = await mountWithRouter(OwnershipCard, { props, path: '/', routes: [{ path: '/projects', component: { render: () => null } }] });
  wrapper = mounted.wrapper;
  return mounted;
}

const admin = { id: 1, username: 'root', is_admin: true };
const dd = (label) => {
  const dt = $$(wrapper, 'dt').find((d) => d.textContent === label);
  return dt.parentElement.querySelector('dd');
};

test('is hidden when there is no container name and makes no request', async () => {
  api = mockApi({});
  await mountCard({ container: null });
  assert.equal($(wrapper, 'section'), null);
  assert.equal(api.calls.length, 0);
});

test('shows a loading line, then project, environment, owner and safe links', async () => {
  const gate = deferred();
  api = mockApi({ 'GET /api/resources/ownership': async () => { await gate.promise; return { body: { ownership: ownership(), project: projectLink() } }; } });
  await mountCard();
  assert.match($(wrapper, '[role="status"]').textContent, /Loading/);
  gate.release();
  await flush();
  assert.equal(dd('Project').textContent.trim(), 'shop');
  assert.equal($(dd('Project'), 'a').getAttribute('href'), '/projects?project=4');
  assert.equal($(dd('Environment'), '.acc-chip').textContent.trim(), 'Production');
  assert.ok($(dd('Environment'), '.env-prod'));
  assert.equal(dd('Owner team').textContent.trim(), 'Platform');
  const runbook = $(dd('Runbook'), 'a');
  assert.equal(runbook.getAttribute('href'), 'https://wiki.example.com/shop');
  assert.equal(runbook.getAttribute('rel'), 'noopener noreferrer');
  assert.equal(runbook.getAttribute('target'), '_blank');
  const footer = wrapper.text();
  assert.match(footer, /From a lighthouse\.\* label/);
  assert.match(footer, /Repository/);
  assert.doesNotMatch(footer, /Dashboard/, 'a javascript: link is never rendered');
  assert.equal(buttonByText(wrapper, 'Edit'), undefined, 'only administrators can edit');
});

test('the request names the container and, on a hub, its node', async () => {
  api = mockApi({ 'GET /api/resources/ownership': { body: { ownership: ownership() } } });
  await mountCard({ container: { name: 'web-1', node_id: 'edge-1' } });
  assert.deepEqual(api.calls[0].query, { kind: 'container', name: 'web-1' });
  wrapper.unmount();
  api.restore();

  sharedState.deploymentMode = 'hub';
  api = mockApi({ 'GET /api/resources/ownership': { body: { ownership: ownership() } } });
  await mountCard({ container: { name: 'web-1', node_id: 'edge-1' } });
  assert.deepEqual(api.calls[0].query, { kind: 'container', name: 'web-1', node_id: 'edge-1' });
});

test('a container with no ownership says so, with a hint only for administrators', async () => {
  api = mockApi({ 'GET /api/resources/ownership': { body: { ownership: { project: '', environment: '', owner_team: '', source: 'none' } } } });
  await mountCard();
  assert.match(wrapper.text(), /No project, environment or owner is set/);
  assert.doesNotMatch(wrapper.text(), /Use Edit/);
  wrapper.unmount();

  await mountCard({ container: { name: 'web-1' } }, admin);
  assert.match(wrapper.text(), /Use Edit to assign them/);
});

test('unset fields read "Not set"/"None" and a project without a link is plain text', async () => {
  api = mockApi({ 'GET /api/resources/ownership': { body: { ownership: ownership({ project: 'loose', environment: '', owner_team: '' }) } } });
  await mountCard();
  assert.equal($(dd('Project'), 'a'), null);
  assert.equal(dd('Project').textContent.trim(), 'loose');
  assert.equal(dd('Environment').textContent.trim(), 'Not set');
  assert.equal(dd('Owner team').textContent.trim(), 'Not set');
  assert.equal(dd('Runbook').textContent.trim(), 'None');
});

test('stays out of the way when the container is not visible (404/400) and says so on other failures', async () => {
  for (const status of [404, 400]) {
    api = mockApi({ 'GET /api/resources/ownership': { status, body: { error: 'not found' } } });
    await mountCard();
    assert.equal($(wrapper, 'section'), null, `HTTP ${status}`);
    wrapper.unmount();
    api.restore();
  }
  for (const reply of [{ status: 500, body: { error: 'boom' } }, { status: 401, body: { error: 'auth' } }, { networkError: true }]) {
    api = mockApi({ 'GET /api/resources/ownership': reply });
    await mountCard();
    assert.match($(wrapper, '[role="alert"]').textContent, /Ownership could not be loaded/);
    assert.equal(buttonByText(wrapper, 'Edit'), undefined);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('administrators get an Edit button that opens the assignment dialog and reloads after saving', async () => {
  api = mockApi({
    'GET /api/resources/ownership': { body: { ownership: ownership() } },
    'GET /api/projects': { body: { projects: [] } },
    'GET /api/admin/teams': { body: [] },
    'PUT /api/resources/assignment': { body: {} },
  });
  await mountCard({ container: { name: 'web-1' } }, admin);
  buttonByText(wrapper, 'Edit').click();
  await flush();
  const dialog = document.body.querySelector('[role="dialog"]');
  assert.match(dialog.querySelector('h2').textContent, /Ownership of web-1/);
  dialog.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
  assert.equal(document.body.querySelector('[role="dialog"]'), null, 'dialog closed after saving');
  assert.equal(api.callsTo('GET', '/api/resources/ownership').length, 3, 'the card loaded once, the dialog once, and the card again after saving');
});

test('cancelling the dialog leaves the card as it was', async () => {
  api = mockApi({
    'GET /api/resources/ownership': { body: { ownership: ownership() } },
    'GET /api/projects': { body: { projects: [] } },
    'GET /api/admin/teams': { body: [] },
  });
  await mountCard({ container: { name: 'web-1' } }, admin);
  buttonByText(wrapper, 'Edit').click();
  await flush();
  buttonByText(document.body.querySelector('[role="dialog"]'), 'Cancel').click();
  await flush();
  assert.equal(document.body.querySelector('[role="dialog"]'), null);
  assert.equal(api.callsTo('GET', '/api/resources/ownership').length, 2, 'only the card and the dialog each loaded once; nothing reloaded');
});

test('switching to another container reloads, and a slow answer for the previous one is ignored', async () => {
  const slow = deferred();
  api = mockApi({
    'GET /api/resources/ownership': async (req) => {
      if (req.query.name === 'old') {
        await slow.promise;
        return { body: { ownership: ownership({ project: 'old-project' }) } };
      }
      return { body: { ownership: ownership({ project: 'new-project' }) } };
    },
  });
  await mountCard({ container: { name: 'old' } });
  await wrapper.setProps({ container: { name: 'new' } });
  await flush();
  assert.equal(dd('Project').textContent.trim(), 'new-project');
  slow.release();
  await flush();
  assert.equal(dd('Project').textContent.trim(), 'new-project');
});

test('when the container goes away while a request is pending, the card stays hidden', async () => {
  const slow = deferred();
  api = mockApi({ 'GET /api/resources/ownership': async () => { await slow.promise; return { body: { ownership: ownership() } }; } });
  await mountCard({ container: { name: 'old' } });
  await wrapper.setProps({ container: { name: '' } });
  await flush();
  assert.equal($(wrapper, 'section'), null);
  slow.release();
  await flush();
  assert.equal($(wrapper, 'section'), null, 'the late answer for the old container does not bring the card back');
});
