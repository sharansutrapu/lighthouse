import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import ProjectFormDialog from '../../../src/features/access/ProjectFormDialog.vue';
import { mount } from '@vue/test-utils';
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

const teams = () => [{ id: 7, name: 'Platform' }, { id: 8, name: 'Data' }];
const stored = () => ({ id: 3, name: 'shop', description: 'The shop', tier: 'high', owner_team_id: 7, runbook_url: 'https://wiki.example.com/shop', runbook_markdown: 'Call Bob', repo_url: '', dashboard_url: '' });
const $ = (selector) => document.body.querySelector(selector);
const dialog = () => $('[role="dialog"]');
const errorText = () => dialog().querySelector('[role="alert"]')?.textContent.trim();
const fieldError = (id) => document.getElementById(`${id}-error`)?.textContent.trim();

async function mountDialog(project = null) {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(ProjectFormDialog, { props: { project }, attachTo: document.body });
  await flush();
}

test('a new project opens an empty form with the team list and focus on the name', async () => {
  api = mockApi({ 'GET /api/admin/teams': { body: teams() } });
  await mountDialog();
  assert.equal(dialog().querySelector('h2').textContent, 'New project');
  assert.equal($('#pf-name').value, '');
  assert.deepEqual([...$('#pf-owner').options].map((o) => o.textContent), ['No owner', 'Platform', 'Data']);
  assert.deepEqual([...$('#pf-tier').options].map((o) => o.textContent), ['Not set', 'Critical', 'High', 'Medium', 'Low']);
  assert.equal(api.calls.length, 1, 'no project is loaded when creating');
  assert.equal(document.activeElement, $('#pf-name'));
});

test('editing loads the full project first and shows a loading state meanwhile', async () => {
  const gate = deferred();
  api = mockApi({
    'GET /api/admin/teams': { body: teams() },
    'GET /api/projects/:id': async () => { await gate.promise; return { body: { project: stored() } }; },
  });
  await mountDialog({ id: 3, name: 'shop' });
  assert.equal(dialog().querySelector('h2').textContent, 'Edit shop');
  assert.match(dialog().textContent, /Loading the project/);
  assert.equal($('#pf-name'), null);
  gate.release();
  await flush();
  assert.equal($('#pf-name').value, 'shop');
  assert.equal($('#pf-tier').value, 'high');
  assert.equal($('#pf-owner').value, '7');
  assert.equal($('#pf-runbook').value, 'Call Bob', 'notes that the list omits are loaded too');
  assert.equal($('#pf-runbook_url').value, 'https://wiki.example.com/shop');
});

test('if the project cannot be loaded the form is not offered, so blanks can never overwrite it', async () => {
  api = mockApi({ 'GET /api/admin/teams': { body: teams() }, 'GET /api/projects/:id': { status: 404, body: { error: 'Project not found' } } });
  await mountDialog({ id: 3, name: 'shop' });
  assert.equal(errorText(), 'Project not found');
  assert.equal($('#pf-name'), null);
  assert.equal(buttonByText(dialog(), 'Save project'), undefined);
  buttonByText(dialog(), 'Close').click();
  assert.equal(wrapper.emitted('close').length, 1);
});

test('a failed team list is mentioned but does not block the form', async () => {
  api = mockApi({ 'GET /api/admin/teams': { status: 403, body: { error: 'x' } } });
  await mountDialog();
  assert.match(dialog().textContent, /team list could not be loaded/);
  assert.ok($('#pf-name'));
});

test('validation errors are reported next to the fields and nothing is sent', async () => {
  api = mockApi({ 'GET /api/admin/teams': { body: teams() } });
  await mountDialog();
  const form = dialog().querySelector('form');
  submit(form);
  await flush();
  assert.equal(fieldError('pf-name'), 'Name is required');
  assert.equal(errorText(), 'Fix the highlighted fields and try again.');
  assert.equal($('#pf-name').getAttribute('aria-invalid'), 'true');

  setValue($('#pf-name'), '-bad name');
  setValue($('#pf-runbook_url'), 'javascript:alert(1)');
  setValue($('#pf-repo_url'), 'https://user:pw@git.example.com/x');
  setValue($('#pf-dashboard_url'), 'https://ok.example.com/with space');
  submit(form);
  await flush();
  assert.match(fieldError('pf-name'), /Use up to 64 letters/);
  assert.match(fieldError('pf-runbook_url'), /Runbook link must be an http or https link/);
  assert.match(fieldError('pf-repo_url'), /Repository link must be an http or https link/);
  assert.match(fieldError('pf-dashboard_url'), /must not contain spaces/);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);

  setValue($('#pf-name'), 'shop');
  setValue($('#pf-runbook_url'), 'https://wiki.example.com/shop');
  setValue($('#pf-repo_url'), '');
  setValue($('#pf-dashboard_url'), '');
  setValue($('#pf-description'), 'x'.repeat(10));
  submit(form);
  await flush();
  assert.equal(fieldError('pf-runbook_url'), undefined, 'a valid link is accepted');
});

test('creating posts the trimmed body, toasts and emits saved with the server response', async () => {
  api = mockApi({ 'GET /api/admin/teams': { body: teams() }, 'POST /api/projects': (req) => ({ status: 201, body: { id: 11, name: req.json.name } }) });
  await mountDialog();
  setValue($('#pf-name'), '  Shop 2  ');
  setValue($('#pf-tier'), 'critical');
  setValue($('#pf-owner'), '8');
  setValue($('#pf-description'), ' desc ');
  setValue($('#pf-repo_url'), 'https://git.example.com/shop');
  setValue($('#pf-runbook'), 'notes\nmore');
  await flush();
  submit(dialog().querySelector('form'));
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/projects')[0].json, {
    name: 'Shop 2',
    description: 'desc',
    tier: 'critical',
    owner_team_id: 8,
    runbook_url: '',
    runbook_markdown: 'notes\nmore',
    repo_url: 'https://git.example.com/shop',
    dashboard_url: '',
  });
  assert.equal(sharedState.toast.title, 'Project saved');
  assert.deepEqual(wrapper.emitted('saved')[0], [{ id: 11, name: 'Shop 2' }]);
});

test('editing PUTs to the project\'s URL with the form values', async () => {
  api = mockApi({
    'GET /api/admin/teams': { body: teams() },
    'GET /api/projects/:id': { body: { project: stored() } },
    'PUT /api/projects/:id': { body: { id: 3 } },
  });
  await mountDialog({ id: 3, name: 'shop' });
  setValue($('#pf-tier'), '');
  setValue($('#pf-owner'), '');
  await flush();
  submit(dialog().querySelector('form'));
  await flush();
  const [call] = api.callsTo('PUT', '/api/projects/3');
  assert.equal(call.json.tier, '');
  assert.equal(call.json.owner_team_id, null);
  assert.equal(call.json.runbook_markdown, 'Call Bob', 'existing notes are kept');
  assert.equal(wrapper.emitted('saved').length, 1);
});

test('server errors (409, 403, network) are shown in the dialog, which stays open', async () => {
  let reply = { status: 409, body: { error: 'A project with that name already exists' } };
  api = mockApi({ 'GET /api/admin/teams': { body: teams() }, 'POST /api/projects': () => reply });
  await mountDialog();
  setValue($('#pf-name'), 'shop');
  const form = dialog().querySelector('form');
  submit(form);
  await flush();
  assert.equal(errorText(), 'A project with that name already exists');
  reply = { status: 403, body: { error: 'Administrator access required' } };
  submit(form);
  await flush();
  assert.equal(errorText(), 'Administrator access required');
  reply = { networkError: true };
  submit(form);
  await flush();
  assert.match(errorText(), /unreachable/);
  assert.equal(wrapper.emitted('saved'), undefined);
  assert.equal($('#pf-name').value, 'shop');
});

test('while saving, the buttons are disabled, a second submit is ignored and Escape does not close', async () => {
  const gate = deferred();
  api = mockApi({ 'GET /api/admin/teams': { body: teams() }, 'POST /api/projects': async () => { await gate.promise; return { body: { id: 1 } }; } });
  await mountDialog();
  setValue($('#pf-name'), 'shop');
  const form = dialog().querySelector('form');
  submit(form);
  await flush(1);
  assert.equal(buttonByText(dialog(), 'Saving').disabled, true);
  assert.equal(buttonByText(dialog(), 'Cancel').disabled, true);
  submit(form);
  dialog().dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/projects').length, 1);
});

test('Cancel and Escape close the dialog without saving', async () => {
  api = mockApi({ 'GET /api/admin/teams': { body: teams() } });
  await mountDialog();
  setValue($('#pf-name'), 'abandoned');
  buttonByText(dialog(), 'Cancel').click();
  dialog().dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});
