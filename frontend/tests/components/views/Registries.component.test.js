import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import Registries from '../../../src/views/Registries.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { resetSession, signIn, mountView, text, findButton, gate, ADMIN, VIEWER } from './_helpers.js';

let api;
let wrapper;

const hub = { id: 1, name: 'GitHub', url: 'ghcr.io', username: 'octocat', has_password: true, is_default: true };
const anon = { id: 2, name: 'Mirror', url: 'mirror.local', username: '', has_password: false };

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
  api = mockApi({ 'GET /api/registries': { body: [hub, anon] }, ...routes });
  ({ wrapper } = await mountView(Registries, options));
  return wrapper;
}
const dialog = () => wrapper.find('[role="dialog"]');

test('renders configured registries with credential status and default badge', async () => {
  await open();
  assert.match(text(wrapper), /2 Configured/);
  const cards = wrapper.findAll('.registry-card');
  assert.equal(cards.length, 2);
  assert.match(cards[0].text(), /GitHub.*ghcr\.io.*Default.*octocat.*Credentials Encrypted/);
  assert.match(cards[1].text(), /Mirror.*\(None \/ Public\).*No Token Saved/);
  assert.doesNotMatch(cards[1].text(), /Default/);
  assert.match(api.callsTo('GET', '/api/registries')[0].headers.authorization, /^Bearer /);
});

test('shows a spinner while loading and an empty state for admins with an Add button', async () => {
  const g = gate();
  api = mockApi({ 'GET /api/registries': () => g.hold({ body: [] }) });
  ({ wrapper } = await mountView(Registries, { settle: 1 }));
  assert.ok(wrapper.find('[role="status"]').exists());
  g.release();
  await flush();
  assert.match(text(wrapper), /No Registries Configured/);
  assert.match(text(wrapper), /Add credentials for private Docker registries/);
  assert.ok(findButton(wrapper, 'Add Private Registry'));
});

test('non-admins cannot see Add or Delete controls and get an explanatory empty state', async () => {
  signIn(VIEWER);
  await open();
  assert.equal(findButton(wrapper, /Add Registry/), undefined);
  assert.equal(wrapper.find('button[aria-label^="Delete registry"]').exists(), false);
  assert.ok(findButton(wrapper, 'Pull Image'), 'pulling stays available');

  api.restore();
  api = mockApi({ 'GET /api/registries': { body: [] } });
  await findButton(wrapper, /Refresh/).trigger('click');
  await flush();
  assert.match(text(wrapper), /An administrator can add credentials/);
  assert.equal(findButton(wrapper, 'Add Private Registry'), undefined);
});

test('a non-admin flag other than literal true is treated as non-admin', async () => {
  sharedState.currentUser = { id: 3, is_admin: 'true' };
  await open();
  assert.equal(findButton(wrapper, /Add Registry/), undefined);
});

test('load failure shows the server message with a working Retry', async () => {
  let fail = true;
  await open({ 'GET /api/registries': () => (fail ? { status: 403, body: { error: 'Forbidden for you' } } : { body: [hub] }) });
  assert.match(wrapper.find('[role="alert"]').text(), /Could not load registries/);
  assert.match(wrapper.find('[role="alert"]').text(), /Forbidden for you/);
  fail = false;
  await findButton(wrapper, 'Retry').trigger('click');
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
  assert.match(text(wrapper), /1 Configured/);
});

test('load failures fall back to an HTTP status message or an unreachable-server message', async () => {
  await open({ 'GET /api/registries': { status: 500, text: 'boom' } });
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to load registries \(HTTP 500\)\./);
  api.restore();
  api = mockApi({ 'GET /api/registries': { networkError: true } });
  await findButton(wrapper, /Refresh/).trigger('click');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /The server could not be reached\./);
});

test('a failed refresh keeps the already loaded registries on screen', async () => {
  await open();
  api.restore();
  api = mockApi({ 'GET /api/registries': { networkError: true } });
  await findButton(wrapper, /Refresh/).trigger('click');
  await flush();
  assert.equal(wrapper.findAll('.registry-card').length, 2);
});

test('Add Registry: Save is disabled until name and URL are filled; whitespace does not count', async () => {
  await open();
  await findButton(wrapper, /Add Registry/).trigger('click');
  const save = () => findButton(wrapper, 'Save Registry');
  assert.notEqual(save().attributes('disabled'), undefined);
  await wrapper.find('#reg-name').setValue('Quay');
  assert.notEqual(save().attributes('disabled'), undefined);
  await wrapper.find('#reg-url').setValue('   ');
  assert.notEqual(save().attributes('disabled'), undefined);
  await wrapper.find('#reg-url').setValue('quay.io');
  assert.equal(save().attributes('disabled'), undefined);
  await wrapper.find('form').trigger('submit');
  await flush();
});

test('submitting the add form with empty fields sends nothing', async () => {
  await open();
  await findButton(wrapper, /Add Registry/).trigger('click');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.equal(api.callsTo('POST', '/api/registries').length, 0);
  assert.ok(dialog().exists());
});

test('Add Registry posts the trimmed payload, closes, toasts and reloads the list', async () => {
  await open({ 'POST /api/registries': { status: 201, body: { id: 9 } } });
  await findButton(wrapper, /Add Registry/).trigger('click');
  await wrapper.find('#reg-name').setValue('  Quay  ');
  await wrapper.find('#reg-url').setValue(' quay.io ');
  await wrapper.find('#reg-username').setValue('bot');
  await wrapper.find('#reg-password').setValue('tok3n');
  await wrapper.find('input[type="checkbox"]').setValue(true);
  await wrapper.find('form').trigger('submit');
  await flush();
  const [post] = api.callsTo('POST', '/api/registries');
  assert.equal(post.headers['content-type'], 'application/json');
  assert.deepEqual(post.json, { name: 'Quay', url: 'quay.io', username: 'bot', password: 'tok3n', is_default: true });
  assert.equal(dialog().exists(), false);
  assert.equal(sharedState.toast.title, 'Registry added');
  assert.equal(api.callsTo('GET', '/api/registries').length, 2);
});

test('provider presets fill the name and URL and the AWS placeholder must be replaced', async () => {
  await open({ 'POST /api/registries': { body: {} } });
  await findButton(wrapper, /Add Registry/).trigger('click');
  const preset = wrapper.find('#reg-preset');
  await preset.setValue('ghcr');
  assert.equal(wrapper.find('#reg-name').element.value, 'GitHub Container Registry');
  assert.equal(wrapper.find('#reg-url').element.value, 'ghcr.io');
  await preset.setValue('dockerhub');
  assert.equal(wrapper.find('#reg-url').element.value, 'https://index.docker.io/v1/');
  await preset.setValue('harbor');
  assert.equal(wrapper.find('#reg-url').element.value, 'https://harbor.internal');

  await preset.setValue('ecr');
  assert.match(wrapper.find('#reg-url').element.value, /ACCOUNT_ID/);
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Replace ACCOUNT_ID/);
  assert.equal(api.callsTo('POST', '/api/registries').length, 0);

  await wrapper.find('#reg-url').setValue('123456789012.dkr.ecr.eu-west-1.amazonaws.com');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.equal(api.callsTo('POST', '/api/registries').length, 1);
});

test('Add Registry shows 4xx validation errors inline and keeps the modal and input', async () => {
  await open({ 'POST /api/registries': { status: 400, body: { error: 'Registry URL is invalid' } } });
  await findButton(wrapper, /Add Registry/).trigger('click');
  await wrapper.find('#reg-name').setValue('Bad');
  await wrapper.find('#reg-url').setValue('::');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Registry URL is invalid/);
  assert.equal(wrapper.find('#reg-name').element.value, 'Bad');
  assert.equal(api.callsTo('GET', '/api/registries').length, 1, 'no reload after a failure');
});

test('Add Registry reports 403 and network failures inline', async () => {
  await open({ 'POST /api/registries': { status: 403, body: { error: 'Admin only' } } });
  await findButton(wrapper, /Add Registry/).trigger('click');
  await wrapper.find('#reg-name').setValue('x');
  await wrapper.find('#reg-url').setValue('y');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Admin only/);

  api.restore();
  api = mockApi({ 'POST /api/registries': { networkError: true } });
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /The server could not be reached/);
});

test('saving disables the form and a second submit sends one request', async () => {
  const g = gate();
  await open({ 'POST /api/registries': () => g.hold({ body: {} }) });
  await findButton(wrapper, /Add Registry/).trigger('click');
  await wrapper.find('#reg-name').setValue('Q');
  await wrapper.find('#reg-url').setValue('q.io');
  await wrapper.find('form').trigger('submit');
  await wrapper.find('form').trigger('submit');
  await flush(2);
  assert.equal(api.callsTo('POST', '/api/registries').length, 1);
  assert.match(findButton(wrapper, /Saving/).text(), /Saving\.\.\./);
  assert.notEqual(findButton(wrapper, /Saving/).attributes('disabled'), undefined);
  assert.notEqual(findButton(wrapper, 'Cancel').attributes('disabled'), undefined);
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await flush();
  assert.ok(dialog().exists(), 'cannot be dismissed while saving');
  g.release();
  await flush();
  assert.equal(dialog().exists(), false);
});

test('Add modal closes with Cancel, the close button, the backdrop and Escape without sending anything', async () => {
  await open();
  for (const dismiss of [
    () => findButton(wrapper, 'Cancel').trigger('click'),
    () => wrapper.find('.close-btn').trigger('click'),
    () => wrapper.find('.modal-overlay').trigger('click'),
    () => document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })),
  ]) {
    await findButton(wrapper, /Add Registry/).trigger('click');
    assert.ok(dialog().exists());
    await dismiss();
    await flush();
    assert.equal(dialog().exists(), false);
  }
  assert.equal(api.calls.filter((c) => c.method !== 'GET').length, 0);
});

test('re-opening the Add modal starts from an empty form without the old error', async () => {
  await open({ 'POST /api/registries': { status: 400, body: { error: 'nope' } } });
  await findButton(wrapper, /Add Registry/).trigger('click');
  await wrapper.find('#reg-name').setValue('old');
  await wrapper.find('#reg-url').setValue('old.io');
  await wrapper.find('form').trigger('submit');
  await flush();
  await findButton(wrapper, 'Cancel').trigger('click');
  await findButton(wrapper, /Add Registry/).trigger('click');
  assert.equal(wrapper.find('#reg-name').element.value, '');
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('Delete: Cancel and Escape send nothing; confirming sends DELETE and reloads', async () => {
  await open({ 'DELETE /api/registries/:id': { body: {} } });
  await wrapper.find('button[aria-label="Delete registry GitHub"]').trigger('click');
  assert.match(dialog().text(), /Remove registry "GitHub"\?/);
  await findButton(wrapper, 'Cancel').trigger('click');
  assert.equal(dialog().exists(), false);
  await wrapper.find('button[aria-label="Delete registry GitHub"]').trigger('click');
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await flush();
  assert.equal(dialog().exists(), false);
  assert.equal(api.callsTo('DELETE', '/api/registries/1').length, 0);

  await wrapper.find('button[aria-label="Delete registry GitHub"]').trigger('click');
  await findButton(wrapper, 'Remove').trigger('click');
  await flush();
  assert.equal(api.callsTo('DELETE', '/api/registries/1').length, 1);
  assert.equal(dialog().exists(), false);
  assert.equal(sharedState.toast.title, 'Registry removed');
  assert.equal(api.callsTo('GET', '/api/registries').length, 2);
});

test('Delete failures (403, 404, network) are toasted and the dialog stays open', async () => {
  await open({ 'DELETE /api/registries/:id': { status: 403, body: { error: 'Only admins may delete' } } });
  await wrapper.find('button[aria-label="Delete registry GitHub"]').trigger('click');
  await findButton(wrapper, 'Remove').trigger('click');
  await flush();
  assert.equal(sharedState.toast.title, 'Delete failed');
  assert.equal(sharedState.toast.message, 'Only admins may delete');
  assert.ok(dialog().exists());

  api.restore();
  api = mockApi({ 'DELETE /api/registries/:id': { networkError: true } });
  await findButton(wrapper, 'Remove').trigger('click');
  await flush();
  assert.equal(sharedState.toast.message, 'The server could not be reached.');
});

test('Delete is guarded against double clicks and cannot be cancelled while running', async () => {
  const g = gate();
  await open({ 'DELETE /api/registries/:id': () => g.hold({ body: {} }) });
  await wrapper.find('button[aria-label="Delete registry GitHub"]').trigger('click');
  const remove = findButton(wrapper, 'Remove').element;
  remove.click();
  remove.click();
  await flush(2);
  assert.equal(api.callsTo('DELETE', '/api/registries/1').length, 1);
  assert.match(findButton(wrapper, /Removing/).text(), /Removing\.\.\./);
  assert.notEqual(findButton(wrapper, 'Cancel').attributes('disabled'), undefined);
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await flush();
  assert.ok(dialog().exists());
  g.release();
  await flush();
  assert.equal(dialog().exists(), false);
});

test('Pull: a registry card pre-selects its vault; the button needs an image tag', async () => {
  await open();
  await wrapper.findAll('.registry-card')[1].findAll('button').find((b) => b.text() === 'Pull Image').trigger('click');
  assert.equal(wrapper.find('#pull-registry').element.value, '2');
  const submit = () => findButton(wrapper, 'Pull Image');
  const modalSubmit = () => wrapper.findAll('[role="dialog"] button').find((b) => b.text() === 'Pull Image');
  assert.notEqual(modalSubmit().attributes('disabled'), undefined);
  await wrapper.find('#pull-image').setValue('   ');
  assert.notEqual(modalSubmit().attributes('disabled'), undefined);
  await wrapper.find('form').trigger('submit');
  assert.equal(api.callsTo('POST', '/api/images/pull').length, 0);
  assert.ok(submit());
});

test('Pull posts the image and registry id and summarises the stream', async () => {
  await open({
    'POST /api/images/pull': {
      body: { details: '{"status":"Pulling from library/redis","id":"alpine"}\n{"status":"Pull complete","id":"abc"}\n{"status":"Status: Downloaded newer image for redis:alpine"}' },
    },
  });
  await findButton(wrapper, 'Pull Image').trigger('click');
  await wrapper.find('#pull-registry').setValue('1');
  await wrapper.find('#pull-image').setValue('  redis:alpine ');
  await wrapper.find('form').trigger('submit');
  await flush();
  const [post] = api.callsTo('POST', '/api/images/pull');
  assert.deepEqual(post.json, { image: 'redis:alpine', registry_id: 1 });
  const output = wrapper.find('.pull-output-box').text();
  assert.match(output, /Pulling from library\/redis: alpine/);
  assert.doesNotMatch(output, /Pull complete/);
  assert.match(output, /Status: Complete/);
  assert.equal(sharedState.toast.title, 'Image pulled');
});

test('Pull uses registry_id 0 for the default registry', async () => {
  await open({ 'POST /api/images/pull': { body: { message: 'done' } } });
  await findButton(wrapper, 'Pull Image').trigger('click');
  await wrapper.find('#pull-image').setValue('redis');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.equal(api.callsTo('POST', '/api/images/pull')[0].json.registry_id, 0);
  assert.match(wrapper.find('.pull-output-box').text(), /done/);
});

test('Pull reports an in-stream failure even though HTTP was 200', async () => {
  await open({ 'POST /api/images/pull': { body: { details: '{"error":"unauthorized: authentication required"}' } } });
  await findButton(wrapper, 'Pull Image').trigger('click');
  await wrapper.find('#pull-image').setValue('private/app');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('.pull-output-box').text(), /Pull failed: unauthorized: authentication required/);
  assert.notEqual(sharedState.toast.title, 'Image pulled');
});

test('Pull reports HTTP errors and network failures in the output box', async () => {
  await open({ 'POST /api/images/pull': { status: 403, body: { error: 'Pulling is not permitted' } } });
  await findButton(wrapper, 'Pull Image').trigger('click');
  await wrapper.find('#pull-image').setValue('x');
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('.pull-output-box').text(), /Pull failed: Pulling is not permitted/);

  api.restore();
  api = mockApi({ 'POST /api/images/pull': { networkError: true } });
  await wrapper.find('form').trigger('submit');
  await flush();
  assert.match(wrapper.find('.pull-output-box').text(), /the server could not be reached/);
});

test('Pull in progress disables inputs and cannot be dismissed or double-submitted', async () => {
  const g = gate();
  await open({ 'POST /api/images/pull': () => g.hold({ body: { message: 'ok' } }) });
  await findButton(wrapper, 'Pull Image').trigger('click');
  await wrapper.find('#pull-image').setValue('big:image');
  await wrapper.find('form').trigger('submit');
  await wrapper.find('form').trigger('submit');
  await flush(2);
  assert.equal(api.callsTo('POST', '/api/images/pull').length, 1);
  assert.match(wrapper.find('.pull-output-box').text(), /Contacting registry/);
  assert.notEqual(wrapper.find('#pull-image').attributes('disabled'), undefined);
  assert.match(findButton(wrapper, /Pulling from Registry/).text(), /Pulling/);
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await wrapper.find('.modal-overlay').trigger('click');
  assert.ok(dialog().exists());
  g.release();
  await flush();
  assert.equal(wrapper.find('#pull-image').attributes('disabled'), undefined);
});

test('a late list response after unmount is discarded', async () => {
  const g = gate();
  api = mockApi({ 'GET /api/registries': () => g.hold({ status: 500, body: { error: 'late' } }) });
  ({ wrapper } = await mountView(Registries, { settle: 1 }));
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.equal(api.callsTo('GET', '/api/registries').length, 1);
});
