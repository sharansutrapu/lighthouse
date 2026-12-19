import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import GitOps from '../../../src/views/GitOps.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  resetSession, signIn, mountView, text, findButton, bodyButton, gate, byId, dialogEl, setEl, submitEl, pressKey, ADMIN, VIEWER,
} from './_helpers.js';

let api;
let wrapper;

const gitProject = { id: 1, name: 'blog', source_type: 'git', repo_url: 'https://github.com/o/blog.git', branch: 'main', compose_path: '', last_commit: 'abcdef1234567', status: 'running', has_auth_token: true };
const inlineProject = { id: 2, name: 'tools', source_type: 'inline', compose_content: 'services: {}', status: 'failed', last_commit: '1234567890' };

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

async function open(routes = {}, options = {}) {
  api = mockApi({ 'GET /api/gitops/projects': { body: [gitProject, inlineProject] }, ...routes });
  ({ wrapper } = await mountView(GitOps, options));
}
const cards = () => wrapper.findAll('.project-card');
const card = (name) => cards().find((c) => c.find('h3').text() === name);
const cardButton = (name, label) => card(name).findAll('button').find((b) => b.text() === label);
const toastNow = () => ({ ...sharedState.toast });

test('renders git and inline projects with their details', async () => {
  await open();
  assert.equal(cards().length, 2);
  const git = card('blog').text();
  assert.match(git, /running/);
  assert.match(git, /https:\/\/github\.com\/o\/blog\.git/);
  assert.match(git, /main/);
  assert.match(git, /docker-compose\.yml/, 'empty compose path shows the default');
  assert.match(git, /Last Commit.*abcdef1/);
  const inline = card('tools').text();
  assert.match(inline, /Inline Compose Stack/);
  assert.match(inline, /Hash Signature.*1234567/);
  assert.doesNotMatch(inline, /Repository/);
  assert.match(api.callsTo('GET', '/api/gitops/projects')[0].headers.authorization, /^Bearer /);
});

test('shows a loading state until the list arrives', async () => {
  const g = gate();
  await open({ 'GET /api/gitops/projects': () => g.hold({ body: [gitProject] }) }, { settle: 1 });
  assert.match(wrapper.find('[role="status"]').text(), /Loading deployments/);
  g.release();
  await flush();
  assert.equal(cards().length, 1);
});

test('empty state differs for admins and read-only users', async () => {
  await open({ 'GET /api/gitops/projects': { body: [] } });
  assert.match(text(wrapper), /No Deployments/);
  assert.ok(findButton(wrapper, 'Create Deployment'));
  assert.match(text(wrapper), /Connect a Git repository/);

  wrapper.unmount();
  api.restore();
  signIn(VIEWER);
  await open({ 'GET /api/gitops/projects': { body: [] } });
  assert.match(text(wrapper), /No Deployments/);
  assert.equal(findButton(wrapper, 'Create Deployment'), undefined);
  assert.equal(findButton(wrapper, /New Deployment/), undefined);
});

test('load errors show the message with Retry; network errors have their own message', async () => {
  let fail = true;
  await open({ 'GET /api/gitops/projects': () => (fail ? { status: 500, body: { error: 'database locked' } } : { body: [gitProject] }) });
  assert.match(wrapper.find('[role="alert"]').text(), /Could not load deployments/);
  assert.match(wrapper.find('[role="alert"]').text(), /database locked/);
  fail = false;
  await findButton(wrapper, 'Retry').trigger('click');
  await flush();
  assert.equal(cards().length, 1);

  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/gitops/projects': { networkError: true } });
  assert.match(wrapper.find('[role="alert"]').text(), /The server could not be reached/);
});

test('a failed refresh does not replace an already loaded list with an error screen', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  api.restore();
  api = mockApi({ 'GET /api/gitops/projects': { networkError: true } });
  context.mock.timers.tick(30000);
  await flush();
  assert.equal(cards().length, 2);
});

test('permission-dependent buttons follow the user flags', async () => {
  signIn({ ...VIEWER, can_edit_deployments: true });
  await open();
  assert.equal(cardButton('blog', 'Remove'), undefined);
  assert.ok(cardButton('blog', 'Sync'));
  assert.ok(cardButton('tools', 'Edit'));
  assert.ok(cardButton('blog', 'History'), 'history is always available');
  assert.equal(findButton(wrapper, /New Deployment/), undefined);

  wrapper.unmount();
  api.restore();
  signIn({ ...VIEWER, can_delete_deployments: true, can_create_deployments: true });
  await open();
  assert.ok(cardButton('blog', 'Remove'));
  assert.equal(cardButton('blog', 'Sync'), undefined);
  assert.equal(cardButton('tools', 'Edit'), undefined);
  assert.ok(findButton(wrapper, /New Deployment/));
});

test('a user without any deployment permission sees History only', async () => {
  signIn(VIEWER);
  await open();
  for (const name of ['blog', 'tools']) {
    assert.deepEqual(card(name).findAll('button').map((b) => b.text()), ['History']);
  }
});

test('create (git): validation relies on required fields and the payload is posted as JSON', async () => {
  await open({ 'POST /api/gitops/projects': { status: 201, body: {} } });
  await findButton(wrapper, /New Deployment/).trigger('click');
  assert.match(dialogEl().textContent, /Create Deployment/);
  for (const id of ['gitops-name', 'gitops-repo', 'gitops-branch']) assert.equal(byId(id).required, true, `${id} is required`);
  assert.equal(byId('gitops-branch').value, 'main');
  assert.equal(byId('gitops-path').value, 'docker-compose.yml');

  setEl('gitops-name', 'shop');
  setEl('gitops-repo', 'https://git.example/shop.git');
  setEl('gitops-token', 's3cret');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  const [post] = api.callsTo('POST', '/api/gitops/projects');
  assert.equal(post.headers['content-type'], 'application/json');
  assert.deepEqual(post.json, {
    id: null, name: 'shop', source_type: 'git', repo_url: 'https://git.example/shop.git', branch: 'main', auth_token: 's3cret',
    has_auth_token: false, clear_auth_token: false, compose_path: 'docker-compose.yml', compose_content: '',
  });
  assert.equal(dialogEl(), null);
  assert.equal(toastNow().message, 'Deployment created');
  assert.equal(api.callsTo('GET', '/api/gitops/projects').length, 2);
});

test('create (inline): switching the source shows the compose editor', async () => {
  await open({ 'POST /api/gitops/projects': { body: {} } });
  await findButton(wrapper, /New Deployment/).trigger('click');
  assert.equal(byId('gitops-compose'), null);
  setEl('gitops-source', 'inline');
  await flush();
  assert.equal(byId('gitops-repo'), null);
  assert.equal(byId('gitops-compose').required, true);
  setEl('gitops-name', 'inline-app');
  setEl('gitops-compose', 'services:\n  web:\n    image: nginx\n');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  const body = api.callsTo('POST', '/api/gitops/projects')[0].json;
  assert.equal(body.source_type, 'inline');
  assert.equal(body.compose_content, 'services:\n  web:\n    image: nginx\n');
});

test('compose files can be uploaded into the editor', async () => {
  await open();
  await findButton(wrapper, /New Deployment/).trigger('click');
  setEl('gitops-source', 'inline');
  await flush();
  const input = dialogEl().querySelector('input[type="file"]');
  const file = new window.File(['services:\n  a: {}\n'], 'compose.yml');
  Object.defineProperty(input, 'files', { configurable: true, value: [file] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  for (let i = 0; i < 400 && byId('gitops-compose').value === ''; i += 1) await flush(1);
  await flush();
  assert.equal(byId('gitops-compose').value, 'services:\n  a: {}\n');
  assert.equal(toastNow().message, 'File loaded successfully');
});

test('choosing no file leaves the editor untouched', async () => {
  await open();
  await findButton(wrapper, /New Deployment/).trigger('click');
  setEl('gitops-source', 'inline');
  await flush();
  const input = dialogEl().querySelector('input[type="file"]');
  Object.defineProperty(input, 'files', { configurable: true, value: [] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.equal(byId('gitops-compose').value, '');
});

test('saving failures: 400 validation message, 403 and network errors are toasted and the form stays', async () => {
  await open({ 'POST /api/gitops/projects': { status: 400, body: { error: 'repository URL is invalid' } } });
  await findButton(wrapper, /New Deployment/).trigger('click');
  setEl('gitops-name', 'bad');
  setEl('gitops-repo', 'nope');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.equal(toastNow().message, 'repository URL is invalid');
  assert.equal(toastNow().type, 'error');
  assert.ok(dialogEl(), 'the form remains open');
  assert.equal(byId('gitops-name').value, 'bad');

  api.restore();
  api = mockApi({ 'POST /api/gitops/projects': { status: 403, body: { error: 'Not allowed to create deployments' } } });
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.equal(toastNow().message, 'Not allowed to create deployments');

  api.restore();
  api = mockApi({ 'POST /api/gitops/projects': { networkError: true } });
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(toastNow().message, /server could not be reached/);
});

test('submitting is guarded against double submit and the dialog cannot be closed meanwhile', async () => {
  const g = gate();
  await open({ 'POST /api/gitops/projects': () => g.hold({ body: {} }) });
  await findButton(wrapper, /New Deployment/).trigger('click');
  setEl('gitops-name', 'slow');
  setEl('gitops-repo', 'https://x/y.git');
  await flush();
  const form = dialogEl().querySelector('form');
  submitEl(form);
  submitEl(form);
  await flush(2);
  assert.equal(api.callsTo('POST', '/api/gitops/projects').length, 1);
  assert.match(bodyButton(/Deploying/).textContent, /Deploying\.\.\./);
  assert.equal(bodyButton(/Deploying/).disabled, true);
  assert.equal(bodyButton('Cancel').disabled, true);
  pressKey('Escape');
  document.body.querySelector('.modal-overlay').click();
  await flush();
  assert.ok(dialogEl());
  g.release();
  await flush();
  assert.equal(dialogEl(), null);
});

test('the create form closes with Cancel, Escape and the backdrop without sending anything', async () => {
  await open();
  for (const dismiss of [
    () => bodyButton('Cancel').click(),
    () => pressKey('Escape'),
    () => document.body.querySelector('.modal-overlay').click(),
  ]) {
    await findButton(wrapper, /New Deployment/).trigger('click');
    assert.ok(dialogEl());
    dismiss();
    await flush();
    assert.equal(dialogEl(), null);
  }
  assert.equal(api.calls.filter((c) => c.method !== 'GET').length, 0);
});

test('Tab cycles focus within the open dialog', async () => {
  await open();
  await findButton(wrapper, /New Deployment/).trigger('click');
  await flush();
  const focusables = [...dialogEl().querySelectorAll('input:not([disabled]), select, button:not([disabled])')];
  focusables.at(-1).focus();
  pressKey('Tab');
  assert.equal(document.activeElement, focusables[0]);
  pressKey('Tab', document, { shiftKey: true });
  assert.equal(document.activeElement, focusables.at(-1));
});

test('editing an inline stack pre-fills the form, locks the name and issues a PUT', async () => {
  await open({ 'PUT /api/gitops/projects/:id': { body: {} } });
  await cardButton('tools', 'Edit').trigger('click');
  assert.match(dialogEl().textContent, /Edit Inline Stack/);
  assert.equal(byId('gitops-name').value, 'tools');
  assert.equal(byId('gitops-name').disabled, true);
  assert.equal(byId('gitops-source'), null, 'source type cannot change when editing');
  assert.equal(byId('gitops-compose').value, 'services: {}');
  setEl('gitops-compose', 'services: {web: {image: nginx}}');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  const [put] = api.callsTo('PUT', '/api/gitops/projects/2');
  assert.equal(put.json.id, 2);
  assert.equal(put.json.compose_content, 'services: {web: {image: nginx}}');
  assert.equal(toastNow().message, 'Deployment updated');
});

test('Sync posts to the sync endpoint, blocks other actions while running and reloads', async () => {
  const g = gate();
  await open({ 'POST /api/gitops/projects/:id/sync': () => g.hold({ body: {} }) });
  await cardButton('blog', 'Sync').trigger('click');
  await cardButton('blog', 'Sync').trigger('click');
  await flush(2);
  assert.equal(api.callsTo('POST', '/api/gitops/projects/1/sync').length, 1);
  assert.match(document.body.textContent, /Processing Action\.\.\./);
  assert.notEqual(cardButton('blog', 'Sync').attributes('disabled'), undefined);
  assert.notEqual(cardButton('blog', 'Remove').attributes('disabled'), undefined);
  g.release();
  await flush();
  assert.equal(toastNow().message, 'Sync triggered');
  assert.doesNotMatch(document.body.textContent, /Processing Action/);
  assert.equal(api.callsTo('GET', '/api/gitops/projects').length, 2);
});

test('Sync failures (403, network) are reported', async () => {
  await open({ 'POST /api/gitops/projects/:id/sync': { status: 403, body: { error: 'Sync is disabled' } } });
  await cardButton('blog', 'Sync').trigger('click');
  await flush();
  assert.equal(toastNow().message, 'Sync is disabled');
  api.restore();
  api = mockApi({ 'POST /api/gitops/projects/:id/sync': { networkError: true } });
  await cardButton('blog', 'Sync').trigger('click');
  await flush();
  assert.match(toastNow().message, /server could not be reached/);
});

test('Remove asks for confirmation naming the deployment; cancelling sends nothing', async () => {
  await open({ 'DELETE /api/gitops/projects/:id': { body: {} } });
  await cardButton('blog', 'Remove').trigger('click');
  assert.match(dialogEl().textContent, /remove "blog"/);
  bodyButton('Cancel').click();
  await flush();
  assert.equal(dialogEl(), null);
  await cardButton('blog', 'Remove').trigger('click');
  pressKey('Escape');
  await flush();
  assert.equal(dialogEl(), null);
  assert.equal(api.callsTo('DELETE', '/api/gitops/projects/1').length, 0);
});

test('confirming removal sends DELETE, toasts and reloads', async () => {
  await open({ 'DELETE /api/gitops/projects/:id': { body: {} } });
  await cardButton('blog', 'Remove').trigger('click');
  bodyButton('Confirm remove').click();
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/gitops/projects/1').length, 1);
  assert.equal(toastNow().message, 'Deployment removed');
  assert.equal(dialogEl(), null);
  assert.equal(api.callsTo('GET', '/api/gitops/projects').length, 2);
});

test('removal failures show the server message or a network message', async () => {
  await open({ 'DELETE /api/gitops/projects/:id': { status: 409, body: { error: 'deployment is running' } } });
  await cardButton('blog', 'Remove').trigger('click');
  bodyButton('Confirm remove').click();
  await flush();
  assert.equal(toastNow().message, 'deployment is running');
  api.restore();
  api = mockApi({ 'DELETE /api/gitops/projects/:id': { networkError: true } });
  await cardButton('blog', 'Remove').trigger('click');
  bodyButton('Confirm remove').click();
  await flush();
  assert.match(toastNow().message, /server could not be reached/);
});

test('History lists deployments with commit, status and logs', async () => {
  await open({
    'GET /api/gitops/projects/:id/deployments': {
      body: [{ id: 9, status: 'success', commit_sha: 'deadbeefcafe', created_at: '2026-01-02T03:04:05Z', logs: 'pulled ok' }, { id: 8, status: 'failed', logs: 'boom' }],
    },
  });
  await cardButton('blog', 'History').trigger('click');
  await flush();
  const dialog = dialogEl();
  assert.match(dialog.textContent, /Deployment History/);
  const items = dialog.querySelectorAll('.history-item');
  assert.equal(items.length, 2);
  assert.match(items[0].textContent, /success.*deadbee.*pulled ok/);
  assert.match(items[1].textContent, /failed/);
  bodyButton('Close').click();
  await flush();
  assert.equal(dialogEl(), null);
});

test('History shows empty, error and network failure states', async () => {
  await open({ 'GET /api/gitops/projects/:id/deployments': { body: [] } });
  await cardButton('blog', 'History').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /No deployments yet\./);
  pressKey('Escape');
  await flush();

  api.restore();
  api = mockApi({ 'GET /api/gitops/projects/:id/deployments': { status: 404, body: { error: 'Project not found' } } });
  await cardButton('blog', 'History').trigger('click');
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Project not found/);
  pressKey('Escape');
  await flush();

  api.restore();
  api = mockApi({ 'GET /api/gitops/projects/:id/deployments': { networkError: true } });
  await cardButton('blog', 'History').trigger('click');
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /server could not be reached/);
});

test('a stale history response does not overwrite the history of the project opened later', async () => {
  const slow = gate();
  await open({
    'GET /api/gitops/projects/:id/deployments': (req) =>
      req.path.endsWith('/1/deployments')
        ? slow.hold({ body: [{ id: 1, status: 'success', logs: 'old project logs' }] })
        : { body: [{ id: 2, status: 'failed', logs: 'new project logs' }] },
  });
  await cardButton('blog', 'History').trigger('click');
  pressKey('Escape');
  await flush();
  await cardButton('tools', 'History').trigger('click');
  await flush();
  slow.release();
  await flush();
  assert.match(dialogEl().textContent, /new project logs/);
  assert.doesNotMatch(dialogEl().textContent, /old project logs/);
});

test('the list is polled every 30 seconds and polling stops after unmount', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  assert.equal(api.callsTo('GET', '/api/gitops/projects').length, 1);
  context.mock.timers.tick(30000);
  await flush();
  assert.equal(api.callsTo('GET', '/api/gitops/projects').length, 2);
  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(90000);
  await flush();
  assert.equal(api.callsTo('GET', '/api/gitops/projects').length, 2);
});

test('a list response that arrives after unmount is ignored', async () => {
  const g = gate();
  await open({ 'GET /api/gitops/projects': () => g.hold({ body: [gitProject] }) }, { settle: 3 });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.equal(document.body.querySelectorAll('.project-card').length, 0);
});
