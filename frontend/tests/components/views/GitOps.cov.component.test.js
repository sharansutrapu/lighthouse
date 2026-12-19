import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import GitOps from '../../../src/views/GitOps.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  resetSession, signIn, mountView, text, findButton, bodyButton, gate, byId, dialogEl, setEl, submitEl, pressKey, ADMIN,
} from './_helpers.js';
import { holdNextJson, fakeFileReader } from './_helpers2.js';

let api;
let wrapper;
const restores = [];

const gitProject = { id: 1, name: 'blog', source_type: 'git', repo_url: 'https://github.com/o/blog.git', branch: 'main', compose_path: '', status: 'running', has_auth_token: true };
const bareProject = { id: 3, name: 'bare', repo_url: 'u', branch: 'dev', status: 'pending' };

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  while (restores.length) restores.pop()();
  resetDom();
  resetSession();
});

async function open(routes = {}, options = {}) {
  api = mockApi({ 'GET /api/gitops/projects': { body: [gitProject, bareProject] }, ...routes });
  ({ wrapper } = await mountView(GitOps, options));
}
const cardButton = (name, label) => wrapper.findAll('.project-card').find((c) => c.find('h3').text() === name).findAll('button').find((b) => b.text() === label);
const toastNow = () => ({ ...sharedState.toast });

test('the empty-state Create Deployment button opens a blank form', async () => {
  await open({ 'GET /api/gitops/projects': { body: [] } });
  await wrapper.find('.empty-state .page-btn.primary').trigger('click');
  assert.match(dialogEl().textContent, /Create Deployment/);
  assert.equal(byId('gitops-name').value, '');
  assert.equal(byId('gitops-name').disabled, false);
});

test('Upload File forwards to the hidden file input; unreadable files show an error', async () => {
  await open();
  await findButton(wrapper, /New Deployment/).trigger('click');
  setEl('gitops-source', 'inline');
  await flush();
  const input = dialogEl().querySelector('input[type="file"]');
  let clicked = 0;
  input.click = () => { clicked += 1; };
  bodyButton('Upload File').click();
  assert.equal(clicked, 1);

  restores.push(fakeFileReader({ fail: true }));
  Object.defineProperty(input, 'files', { configurable: true, value: [new window.File(['x'], 'c.yml')] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.equal(toastNow().message, 'Failed to read file');
  assert.equal(toastNow().type, 'error');
  assert.equal(byId('gitops-compose').value, '');
});

test('a backdrop click closes the history and confirmation dialogs', async () => {
  await open({ 'GET /api/gitops/projects/:id/deployments': { body: [] } });
  await cardButton('blog', 'History').trigger('click');
  await flush();
  document.body.querySelector('.modal-overlay').click();
  await flush();
  assert.equal(dialogEl(), null);

  await cardButton('blog', 'Remove').trigger('click');
  assert.ok(dialogEl());
  document.body.querySelector('.modal-overlay').click();
  await flush();
  assert.equal(dialogEl(), null);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
});

test('a list failure that arrives after unmount is ignored', async () => {
  const g = gate();
  api = mockApi({ 'GET /api/gitops/projects': () => g.hold({ networkError: true }) });
  ({ wrapper } = await mountView(GitOps, { settle: 1 }));
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});


test('the confirmation falls back to a generic name when the project vanished from the list', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  let gone = false;
  await open({ 'GET /api/gitops/projects': () => ({ body: gone ? [bareProject] : [gitProject, bareProject] }) });
  await cardButton('blog', 'Remove').trigger('click');
  assert.match(dialogEl().textContent, /remove "blog"/);
  gone = true;
  context.mock.timers.tick(30000);
  await flush();
  assert.match(dialogEl().textContent, /remove this deployment\?/);
});

test('non-array project and history payloads are treated as empty', async () => {
  await open({ 'GET /api/gitops/projects': { body: { oops: true } } });
  assert.match(text(wrapper), /No Deployments/);
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/gitops/projects/:id/deployments': { body: { oops: true } } });
  await cardButton('blog', 'History').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /No deployments yet\./);
});

test('inline projects missing optional fields open with defaults', async () => {
  await open({ 'GET /api/gitops/projects': { body: [{ id: 7, name: 'bare-inline', source_type: 'inline', status: 'pending' }] } });
  await cardButton('bare-inline', 'Edit').trigger('click');
  assert.equal(byId('gitops-compose').value, '');
  assert.match(dialogEl().textContent, /Edit Inline Stack/);
});

test('a list that is superseded while its body is being read is discarded', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  let calls = 0;
  await open({ 'GET /api/gitops/projects': () => ({ body: calls++ === 0 ? [gitProject] : [bareProject] }) });
  const held = holdNextJson();
  restores.push(held.restore);
  context.mock.timers.tick(30000);
  await flush(3);
  context.mock.timers.tick(30000);
  await flush(3);
  held.release();
  await flush();
  assert.deepEqual(wrapper.findAll('.project-card h3').map((h) => h.text()), ['bare']);
});

test('a list body that finishes parsing after unmount is ignored', async () => {
  const held = holdNextJson();
  restores.push(held.restore);
  api = mockApi({ 'GET /api/gitops/projects': { body: [gitProject] } });
  ({ wrapper } = await mountView(GitOps, { settle: 2 }));
  wrapper.unmount();
  wrapper = null;
  held.release();
  await flush();
  assert.equal(toastNow().visible, false);
});

test('a superseded poll that fails is ignored', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  const g = gate();
  let calls = 0;
  await open({
    'GET /api/gitops/projects': () => {
      calls += 1;
      if (calls === 2) return g.hold({ networkError: true });
      return { body: [gitProject] };
    },
  });
  context.mock.timers.tick(30000);
  await flush(2);
  context.mock.timers.tick(30000);
  await flush(2);
  g.release();
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
  assert.equal(wrapper.findAll('.project-card').length, 1);
});

test('history: a body superseded by a newer request or arriving after unmount is discarded', async () => {
  await open({ 'GET /api/gitops/projects/:id/deployments': { body: [{ id: 1, status: 'success', logs: 'L' }] } });
  const held = holdNextJson();
  restores.push(held.restore);
  await cardButton('blog', 'History').trigger('click');
  await flush(3);
  await cardButton('bare', 'History').trigger('click');
  await flush(3);
  held.release();
  await flush();
  assert.equal(dialogEl().querySelectorAll('.history-item').length, 1);

  const held2 = holdNextJson();
  restores.push(held2.restore);
  await cardButton('blog', 'History').trigger('click');
  await flush(3);
  wrapper.unmount();
  wrapper = null;
  held2.release();
  await flush();
});

test('a history network failure after the dialog was reopened for another project is ignored', async () => {
  const slow = gate();
  await open({
    'GET /api/gitops/projects/:id/deployments': (req) =>
      req.path.includes('/1/') ? slow.hold({ networkError: true }) : { body: [{ id: 2, status: 'success', logs: 'fine' }] },
  });
  await cardButton('blog', 'History').trigger('click');
  await flush(2);
  await cardButton('bare', 'History').trigger('click');
  await flush();
  slow.release();
  await flush();
  assert.equal(dialogEl().querySelector('[role="alert"]'), null);
  assert.equal(dialogEl().querySelectorAll('.history-item').length, 1);
});

test('a history failure arriving after unmount is ignored', async () => {
  const slow = gate();
  await open({ 'GET /api/gitops/projects/:id/deployments': () => slow.hold({ networkError: true }) });
  await cardButton('blog', 'History').trigger('click');
  await flush(2);
  wrapper.unmount();
  wrapper = null;
  slow.release();
  await flush();
});

test('Retry after a failed first load shows the list; Escape closes the history dialog', async () => {
  let fail = true;
  await open({
    'GET /api/gitops/projects': () => (fail ? { status: 500, text: 'oops' } : { body: [gitProject] }),
    'GET /api/gitops/projects/:id/deployments': { body: [{ id: 1, status: 'success', logs: 'x', created_at: 'garbage' }] },
  });
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to load deployments/);
  fail = false;
  await findButton(wrapper, 'Retry').trigger('click');
  await flush();
  await cardButton('blog', 'History').trigger('click');
  await flush();
  assert.match(dialogEl().textContent, /\u2014/, 'an unparsable date and missing sha show a dash');
  pressKey('Escape');
  await flush();
  assert.equal(dialogEl(), null);
});

test('create (git): branch and compose path can be customised', async () => {
  await open({ 'POST /api/gitops/projects': { status: 201, body: {} } });
  await findButton(wrapper, /New Deployment/).trigger('click');
  setEl('gitops-name', 'svc');
  setEl('gitops-repo', 'https://git.example/svc.git');
  setEl('gitops-branch', 'release');
  setEl('gitops-path', 'deploy/compose.yml');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  const body = api.callsTo('POST', '/api/gitops/projects')[0].json;
  assert.equal(body.branch, 'release');
  assert.equal(body.compose_path, 'deploy/compose.yml');
  assert.equal(byId('gitops-name'), null);
});