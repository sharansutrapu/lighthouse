import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import AssignmentDialog from '../../../src/features/access/AssignmentDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { buttonByText, deferred, flush, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const $ = (selector) => document.body.querySelector(selector);
const dialog = () => $('[role="dialog"]');
const errorText = () => dialog().querySelector('[role="alert"]')?.textContent.trim();

const labelOnly = () => ({ project: 'shop', project_id: 4, environment: 'prod', owner_team: 'Platform', owner_team_id: 7, source: 'label', sources: { project: 'label', environment: 'label', owner: 'label' } });
const overridden = () => ({ project: 'shop', project_id: 4, environment: 'staging', owner_team: 'Data', owner_team_id: 8, source: 'assignment', sources: { project: 'assignment', environment: 'assignment', owner: 'assignment' } });

function routes(ownership = labelOnly(), over = {}) {
  return {
    'GET /api/resources/ownership': { body: { ownership } },
    'GET /api/projects': { body: { projects: [{ id: 4, name: 'shop' }, { id: 5, name: 'blog' }] } },
    'GET /api/admin/teams': { body: [{ id: 7, name: 'Platform' }, { id: 8, name: 'Data' }] },
    ...over,
  };
}

async function mountDialog(props = { name: 'web-1' }) {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(AssignmentDialog, { props, attachTo: document.body });
  await flush();
}

test('loads current ownership, projects and teams for the right container and node', async () => {
  api = mockApi(routes());
  await mountDialog({ name: 'web-1', nodeId: 'edge-1' });
  const [call] = api.callsTo('GET', '/api/resources/ownership');
  assert.deepEqual(call.query, { kind: 'container', name: 'web-1', node_id: 'edge-1' });
  assert.equal(dialog().querySelector('h2').textContent, 'Ownership of web-1');
  assert.match(dialog().textContent, /Right now: project shop, environment Production, owner team Platform \(From a lighthouse\.\* label\)/);
  assert.deepEqual([...$('#ad-project').options].map((o) => o.textContent), ['Use the labels', 'shop', 'blog']);
  assert.deepEqual([...$('#ad-team').options].map((o) => o.textContent), ["Use the project's owner or the labels", 'Platform', 'Data']);
});

test('without a node the query carries no node_id', async () => {
  api = mockApi(routes());
  await mountDialog({ name: 'web-1' });
  assert.equal(api.callsTo('GET', '/api/resources/ownership')[0].query.node_id, undefined);
});

test('label-derived values are not turned into overrides: the form starts empty and Remove is offered only for real overrides', async () => {
  api = mockApi(routes(labelOnly()));
  await mountDialog();
  assert.equal($('#ad-project').value, '');
  assert.equal($('#ad-env').value, '');
  assert.equal($('#ad-team').value, '');
  assert.equal(buttonByText(dialog(), 'Remove override'), undefined);
});

test('existing overrides prefill the form and offer Remove override', async () => {
  api = mockApi(routes(overridden()));
  await mountDialog();
  assert.equal($('#ad-project').value, '4');
  assert.equal($('#ad-env').value, 'staging');
  assert.equal($('#ad-team').value, '8');
  assert.ok(buttonByText(dialog(), 'Remove override'));
});

test('shows a loading state while the data is fetched', async () => {
  const gate = deferred();
  api = mockApi(routes(labelOnly(), { 'GET /api/resources/ownership': async () => { await gate.promise; return { body: { ownership: labelOnly() } }; } }));
  await mountDialog();
  assert.match(dialog().textContent, /Loading/);
  assert.equal($('#ad-project'), null);
  gate.release();
  await flush();
  assert.ok($('#ad-project'));
});

test('if the current ownership cannot be loaded no form is offered, so an unknown override can never be erased', async () => {
  api = mockApi(routes(labelOnly(), { 'GET /api/resources/ownership': { status: 403, body: { error: 'Administrator access required' } } }));
  await mountDialog();
  assert.equal(errorText(), 'Administrator access required');
  assert.equal($('#ad-project'), null);
  assert.equal(buttonByText(dialog(), 'Save'), undefined);
  buttonByText(dialog(), 'Close').click();
  assert.equal(wrapper.emitted('close').length, 1);
});

test('a failed project or team list does not block the dialog', async () => {
  api = mockApi(routes(labelOnly(), { 'GET /api/projects': { status: 500, body: { error: 'x' } }, 'GET /api/admin/teams': { networkError: true } }));
  await mountDialog();
  assert.deepEqual([...$('#ad-project').options].map((o) => o.textContent), ['Use the labels']);
  assert.ok(buttonByText(dialog(), 'Save'));
});

test('environment validation: aliases are accepted, bad names are reported and nothing is sent', async () => {
  api = mockApi(routes(labelOnly(), { 'PUT /api/resources/assignment': { body: {} } }));
  await mountDialog();
  setValue($('#ad-env'), 'Not Valid!');
  await flush();
  assert.match($('#ad-env-error').textContent, /Use lower-case letters/);
  assert.equal($('#ad-env').getAttribute('aria-invalid'), 'true');
  submit(dialog().querySelector('form'));
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 0);

  setValue($('#ad-env'), 'Production');
  await flush();
  assert.equal($('#ad-env-error'), null);
});

test('Save PUTs the assignment with normalised values, toasts and emits saved', async () => {
  api = mockApi(routes(labelOnly(), { 'PUT /api/resources/assignment': { body: {} } }));
  await mountDialog({ name: 'web-1', nodeId: 'edge-1' });
  setValue($('#ad-project'), '5');
  setValue($('#ad-env'), ' Production ');
  setValue($('#ad-team'), '8');
  await flush();
  submit(dialog().querySelector('form'));
  await flush();
  assert.deepEqual(api.callsTo('PUT', '/api/resources/assignment')[0].json, {
    kind: 'container',
    name: 'web-1',
    node_id: 'edge-1',
    project_id: 5,
    environment: 'prod',
    owner_team_id: 8,
  });
  assert.equal(sharedState.toast.title, 'Ownership updated');
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('Remove override sends an empty assignment', async () => {
  api = mockApi(routes(overridden(), { 'PUT /api/resources/assignment': { body: {} } }));
  await mountDialog();
  buttonByText(dialog(), 'Remove override').click();
  await flush();
  assert.deepEqual(api.callsTo('PUT', '/api/resources/assignment')[0].json, {
    kind: 'container',
    name: 'web-1',
    node_id: '',
    project_id: null,
    environment: '',
    owner_team_id: null,
  });
  assert.equal(sharedState.toast.message, 'web-1: override removed');
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('server errors (400, 403, network) are shown and the dialog stays open', async () => {
  let reply = { status: 400, body: { error: 'Unknown project' } };
  api = mockApi(routes(labelOnly(), { 'PUT /api/resources/assignment': () => reply }));
  await mountDialog();
  const form = dialog().querySelector('form');
  submit(form);
  await flush();
  assert.equal(errorText(), 'Unknown project');
  reply = { status: 403, body: { error: 'Administrator access required' } };
  submit(form);
  await flush();
  assert.equal(errorText(), 'Administrator access required');
  reply = { networkError: true };
  submit(form);
  await flush();
  assert.match(errorText(), /unreachable/);
  assert.equal(wrapper.emitted('saved'), undefined);
  assert.equal(wrapper.emitted('close'), undefined);
});

test('while saving every button is disabled, a second submit is ignored and Escape does not close', async () => {
  const gate = deferred();
  api = mockApi(routes(overridden(), { 'PUT /api/resources/assignment': async () => { await gate.promise; return { body: {} }; } }));
  await mountDialog();
  const form = dialog().querySelector('form');
  submit(form);
  await flush(1);
  assert.equal(buttonByText(dialog(), 'Saving').disabled, true);
  assert.equal(buttonByText(dialog(), 'Remove override').disabled, true);
  assert.equal(buttonByText(dialog(), 'Cancel').disabled, true);
  submit(form);
  dialog().dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  gate.release();
  await flush();
  assert.equal(api.callsTo('PUT', '/api/resources/assignment').length, 1);
});

test('Cancel closes without sending anything', async () => {
  api = mockApi(routes());
  await mountDialog();
  buttonByText(dialog(), 'Cancel').click();
  assert.equal(wrapper.emitted('close').length, 1);
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 0);
});
