import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import DiskReclaimModal from '../../../src/components/DiskReclaimModal.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { setSessionLostHandler } from '../../../src/utils/authRefresh.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { signIn, resetSession, byText, key, wrap, gate, held } from './_helpers.js';

const df = {
  total_reclaimable: 3 * 1024 ** 3,
  layers_size: 1024 ** 3,
  containers_count: 4,
  containers_size: 1024 ** 2,
  images_count: 10,
  images_reclaimable: 2 * 1024 ** 3,
  volumes_count: 2,
  volumes_reclaimable: 2048,
  build_cache_count: 7,
  build_cache_reclaimable: 4096,
};
const category = (count, items = []) => ({ count, size_bytes: count * 1024, exact: true, items });
const previewBody = (over = {}) => ({
  token: 'tok-1',
  total_count: 3,
  total_bytes: 3072,
  expires_at: '2030-01-01T00:00:00Z',
  containers: category(3, [{ id: 'c1', name: 'old-web', size_bytes: 1024, age_seconds: 7200 }, { id: 'c2', name: 'kept', protected: true, protected_reasons: ['in_use'] }]),
  ...over,
});

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  setSessionLostHandler(() => {});
  resetSession();
});

async function open(routes = {}) {
  signIn();
  api = mockApi({ 'GET /api/system/df': { body: df }, ...routes });
  wrapper = mount(DiskReclaimModal, { attachTo: document.body });
  await flush();
}
const btn = (text) => byText(wrapper.element, 'button', text);
const checkbox = (title) => wrap(byText(wrapper.element, 'label.target-card', title).element.querySelector('input'));
const review = () => btn('Review What Will Be Deleted');
test('shows a loading state, then the reclaimable totals and target choices', async () => {
  signIn();
  const g = gate();
  api = mockApi({ 'GET /api/system/df': held(g, { body: df }) });
  wrapper = mount(DiskReclaimModal, { attachTo: document.body });
  await flush(1);
  assert.match(wrapper.get('.loading-state').text(), /Analyzing host storage/);
  assert.equal(wrapper.get('[role="dialog"]').attributes('aria-busy'), 'true');
  assert.equal(review().disabled, true, 'cannot start before usage is known');
  g.release();
  await flush();
  assert.equal(wrapper.find('.loading-state').exists(), false);
  assert.equal(wrapper.get('.banner-val').text(), '3 GB');
  assert.match(wrapper.get('.total-reclaim-banner').text(), /Host Layer Cache: 1 GB/);
  assert.match(wrapper.text(), /4 containers total/);
  assert.match(wrapper.text(), /10 images stored/);
  assert.equal(checkbox('Stopped Containers').checked, true);
  assert.equal(checkbox('Unused & Dangling Images').checked, true);
  assert.equal(checkbox('Unused Docker Volumes').checked, false, 'volumes are opt-in');
  assert.equal(checkbox('Docker Build Cache').checked, true);
  assert.equal(wrapper.get('[role="dialog"]').attributes('aria-busy'), 'false');
});

test('focus starts on the close button and returns to the opener on unmount', async () => {
  const opener = document.createElement('button');
  document.body.appendChild(opener);
  opener.focus();
  await open();
  assert.equal(document.activeElement, wrapper.get('.close-btn').element);
  wrapper.unmount();
  wrapper = null;
  assert.equal(document.activeElement, opener);
  opener.remove();
});

test('disk usage errors are shown with a retry: server message, fallback, 401/403 and network failure', async () => {
  signIn();
  api = mockApi({ 'GET /api/system/df': { status: 500, body: { error: 'Docker daemon is down' } } });
  wrapper = mount(DiskReclaimModal, { attachTo: document.body });
  await flush();
  assert.equal(wrapper.get('.df-error').attributes('role'), 'alert');
  assert.equal(wrapper.get('.df-error p').text(), 'Docker daemon is down');
  assert.equal(review().disabled, true);

  api.restore();
  api = mockApi({ 'GET /api/system/df': { status: 502, text: 'bad gateway' } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(wrapper.get('.df-error p').text(), 'Could not read disk usage (HTTP 502).');

  api.restore();
  api = mockApi({ 'GET /api/system/df': { status: 403, body: { error: 'Administrator access required' } } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(wrapper.get('.df-error p').text(), 'Administrator access required');

  api.restore();
  let lost = 0;
  setSessionLostHandler(() => (lost += 1));
  api = mockApi({ 'GET /api/system/df': { status: 401, body: { error: 'Authentication required' } } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(wrapper.get('.df-error p').text(), 'Authentication required');
  assert.equal(lost, 1, 'a 401 ends the session');

  api.restore();
  api = mockApi({ 'GET /api/system/df': { networkError: true } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(wrapper.get('.df-error p').text(), 'Could not reach the server to read disk usage.');

  api.restore();
  api = mockApi({ 'GET /api/system/df': { body: df } });
  await btn('Retry').trigger('click');
  await flush();
  assert.equal(wrapper.find('.df-error').exists(), false);
  assert.ok(wrapper.find('.targets-list').exists(), 'recovers once the server answers');
});

test('the preview request carries exactly the ticked categories; all-images needs images', async () => {
  await open({ 'GET /api/system/prune/preview': { body: previewBody() } });
  const allImages = () => wrapper.get('.all-images-toggle input');
  assert.equal(allImages().element.disabled, false);
  await checkbox('Unused & Dangling Images').setValue(false);
  assert.equal(allImages().element.disabled, true, 'all-images is meaningless without images');
  await checkbox('Unused & Dangling Images').setValue(true);
  await allImages().setValue(true);
  await checkbox('Unused Docker Volumes').setValue(true);
  await review().trigger('click');
  await flush();
  const call = api.callsTo('GET', '/api/system/prune/preview')[0];
  assert.deepEqual(call.query, { containers: '1', images: '1', all: '1', volumes: '1', build_cache: '1' });
  assert.match(wrapper.text(), /3 items/);
});

test('Review is disabled when no category is selected', async () => {
  await open();
  for (const t of ['Stopped Containers', 'Unused & Dangling Images', 'Docker Build Cache']) await checkbox(t).setValue(false);
  assert.equal(review().disabled, true);
  await checkbox('Stopped Containers').setValue(true);
  assert.equal(review().disabled, false);
});

test('a failed or empty preview shows why and deletes nothing', async () => {
  await open({ 'GET /api/system/prune/preview': { status: 500, body: { error: 'preview exploded' } } });
  await review().trigger('click');
  await flush();
  assert.equal(wrapper.get('.sf-state-error').text(), 'Could not prepare the clean-up preview: preview exploded');
  assert.equal(wrapper.find('.sf-prune').exists(), false, 'stays on the selection screen');

  api.restore();
  api = mockApi({ 'GET /api/system/prune/preview': { body: { total_count: 1 } } });
  await review().trigger('click');
  await flush();
  assert.match(wrapper.get('.sf-state-error').text(), /did not return a clean-up preview/);

  api.restore();
  api = mockApi({ 'GET /api/system/prune/preview': { networkError: true } });
  await review().trigger('click');
  await flush();
  assert.match(wrapper.get('.sf-state-error').text(), /The server is unreachable/);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});

test('the preview step lists what will be deleted; Back returns to selection', async () => {
  await open({ 'GET /api/system/prune/preview': { body: previewBody() } });
  await review().trigger('click');
  await flush();
  assert.ok(wrapper.find('.sf-prune').exists());
  assert.match(wrapper.get('.sf-prune').text(), /old-web/);
  assert.match(wrapper.get('.sf-prune').text(), /1 kept/);
  assert.equal(btn('Delete 3 items (3 KB)').disabled, false);
  assert.equal(wrapper.find('.targets-list').exists(), false);
  await btn('Back').trigger('click');
  assert.ok(wrapper.find('.targets-list').exists());
  assert.ok(review());
});

test('confirming deletes with the preview token, toasts and emits reclaimed then close; double click sends once', async () => {
  const g = gate();
  await open({
    'GET /api/system/prune/preview': { body: previewBody() },
    'POST /api/operations/system.prune/run': held(g, { body: { result: { message: 'Reclaimed 3 KB' } } }),
  });
  await checkbox('Unused & Dangling Images').setValue(false);
  await review().trigger('click');
  await flush();
  const confirm = btn('Delete 3 items');
  confirm.element.click();
  confirm.element.click();
  await flush(1);
  assert.equal(btn('Deleting...').element.disabled, true);
  assert.equal(btn('Back').element.disabled, true, 'cannot back out mid-delete');
  assert.equal(wrapper.get('.close-btn').element.disabled, true);
  await wrapper.get('.close-btn').trigger('click');
  key(wrapper.get('[role="dialog"]').element, 'Escape');
  await wrapper.get('.modal-overlay').trigger('click');
  assert.equal(wrapper.emitted('close'), undefined, 'cannot be dismissed while deleting');
  g.release();
  await flush();
  const runs = api.callsTo('POST', '/api/operations/system.prune/run');
  assert.equal(runs.length, 1);
  assert.deepEqual(runs[0].json, {
    params: { containers: 'true', images: 'false', all_images: 'false', volumes: 'false', build_cache: 'true', token: 'tok-1' },
  });
  assert.equal(sharedState.toast.title, 'Disk reclaim complete');
  assert.equal(sharedState.toast.message, 'Reclaimed 3 KB.');
  assert.equal(wrapper.emitted('reclaimed').length, 1);
  assert.equal(wrapper.emitted('close').length, 1);
});

test('volumes in the preview require an explicit acknowledgement before Delete works', async () => {
  const body = previewBody({ volumes: category(1, [{ id: 'v1', name: 'pgdata', size_bytes: 10 }]), total_count: 4 });
  await open({
    'GET /api/system/prune/preview': { body },
    'POST /api/operations/system.prune/run': { body: { run: { message: 'ok' } } },
  });
  await checkbox('Unused Docker Volumes').setValue(true);
  await review().trigger('click');
  await flush();
  assert.equal(wrapper.get('.sf-prune-warn').attributes('role'), 'alert');
  const confirm = () => byText(wrapper.element, '.modal-actions button', 'Delete 4 items');
  assert.equal(confirm().disabled, true);
  confirm().click();
  await flush(1);
  assert.equal(api.callsTo('POST', '/api/operations/system.prune/run').length, 0, 'unacknowledged delete sends nothing');
  await wrapper.get('.sf-check input').setValue(true);
  assert.equal(confirm().disabled, false);
  confirm().click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/operations/system.prune/run').length, 1);
  assert.equal(api.callsTo('POST', '/api/operations/system.prune/run')[0].json.params.volumes, 'true');
});

test('an empty preview offers nothing to delete', async () => {
  await open({ 'GET /api/system/prune/preview': { body: previewBody({ total_count: 0, total_bytes: 0, containers: category(0) }) } });
  await review().trigger('click');
  await flush();
  const confirm = byText(wrapper.element, '.modal-actions button', 'Nothing to delete');
  assert.equal(confirm.disabled, true);
});

test('a refused delete shows the blocking message; a stale preview returns to selection and reloads usage', async () => {
  await open({
    'GET /api/system/prune/preview': { body: previewBody() },
    'POST /api/operations/system.prune/run': { status: 409, body: { findings: [{ severity: 'block', code: 'prune_candidates_changed', message: 'Things changed since the preview.' }] } },
  });
  await review().trigger('click');
  await flush();
  btn('Delete 3 items').element.click();
  await flush();
  assert.equal(wrapper.get('.sf-state-error').text(), 'Things changed since the preview.');
  assert.ok(wrapper.find('.targets-list').exists(), 'stale preview sends the person back to selection');
  assert.equal(api.callsTo('GET', '/api/system/df').length, 2, 'usage is reloaded');
  assert.equal(wrapper.emitted('close'), undefined);
  assert.equal(wrapper.emitted('reclaimed'), undefined);

  api.restore();
  api = mockApi({
    'GET /api/system/df': { body: df },
    'GET /api/system/prune/preview': { body: previewBody() },
    'POST /api/operations/system.prune/run': { status: 403, body: { error: 'Administrator access required' } },
  });
  await review().trigger('click');
  await flush();
  btn('Delete 3 items').element.click();
  await flush();
  assert.equal(wrapper.get('.sf-state-error').text(), 'Administrator access required');
  assert.ok(wrapper.find('.sf-prune').exists(), 'a non-stale failure keeps the preview so it can be retried');
  assert.equal(btn('Delete 3 items').element.disabled, false);

  api.restore();
  api = mockApi({ 'POST /api/operations/system.prune/run': { networkError: true } });
  btn('Delete 3 items').element.click();
  await flush();
  assert.match(wrapper.get('.sf-state-error').text(), /unreachable/);
});

test('Cancel, the close button, Escape and a backdrop click emit close; clicks inside do not', async () => {
  await open();
  await wrapper.get('[role="dialog"]').trigger('click');
  assert.equal(wrapper.emitted('close'), undefined);
  await btn('Cancel').trigger('click');
  await wrapper.get('.close-btn').trigger('click');
  await wrapper.get('.modal-overlay').trigger('click');
  key(wrapper.get('[role="dialog"]').element, 'Escape');
  assert.equal(wrapper.emitted('close').length, 4);
});

test('Tab wraps inside the dialog', async () => {
  await open();
  const focusables = [...wrapper.element.querySelectorAll('button:not([disabled]), input:not([disabled]), [href]')];
  const last = focusables.at(-1);
  last.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, focusables[0]);
});

test('unmounting while usage is loading does not throw or update state', async () => {
  signIn();
  const g = gate();
  api = mockApi({ 'GET /api/system/df': held(g, { body: df }) });
  wrapper = mount(DiskReclaimModal, { attachTo: document.body });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});
