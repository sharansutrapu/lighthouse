import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import DiskReclaimModal from '../../../src/components/DiskReclaimModal.vue';
import { setSessionLostHandler } from '../../../src/utils/authRefresh.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { signIn, resetSession, byText, key, gate, held } from './_helpers.js';

const df = {
  total_reclaimable: 0,
  layers_size: 'not-a-number',
  containers_count: 0,
  containers_size: -5,
  images_count: 1,
  images_reclaimable: 2048,
  volumes_count: 0,
  volumes_reclaimable: 0,
  build_cache_count: 0,
  build_cache_reclaimable: 0,
};
const category = (count) => ({ count, size_bytes: count * 1024, exact: true, items: [{ id: 'c1', name: 'old-web', size_bytes: 1024, age_seconds: 7200 }] });
const previewBody = () => ({ token: 'tok-1', total_count: 1, total_bytes: 1024, expires_at: '2030-01-01T00:00:00Z', containers: category(1) });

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
const keydown = (k, init = {}, target = wrapper.get('.modal-overlay').element) => {
  const event = new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(event);
  return event;
};

test('empty, negative and non-numeric sizes are shown as 0 B', async () => {
  await open();
  assert.equal(wrapper.get('.banner-val').text(), '0 B');
  assert.match(wrapper.get('.total-reclaim-banner').text(), /Host Layer Cache: 0 B/);
  const sizes = wrapper.findAll('.target-size').map((s) => s.text());
  assert.deepEqual(sizes, ['0 B', '2 KB', '0 B', '0 B']);
});

test('while the preview is being prepared the button says so and the dialog can still be closed', async () => {
  const g = gate();
  await open({ 'GET /api/system/prune/preview': held(g, { body: previewBody() }) });
  btn('Review What Will Be Deleted').element.click();
  await flush(1);
  const working = btn('Checking what will be deleted...');
  assert.equal(working.element.disabled, true);
  assert.equal(btn('Cancel').element.disabled, true);
  assert.equal(wrapper.get('[role="dialog"]').attributes('aria-busy'), 'true');
  keydown('Escape');
  assert.equal(wrapper.emitted('close').length, 1, 'only a running delete blocks closing');
  g.release();
  await flush();
  assert.ok(btn('Back'));
});

test('a preview that arrives after the dialog was closed is ignored', async () => {
  const g = gate();
  await open({ 'GET /api/system/prune/preview': held(g, { body: previewBody() }) });
  btn('Review What Will Be Deleted').element.click();
  await flush(1);
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});

test('Tab during a running delete has nothing to focus and is left alone; Shift+Tab wraps from the first control', async () => {
  const g = gate();
  await open({
    'GET /api/system/prune/preview': { body: previewBody() },
    'POST /api/operations/system.prune/run': held(g, { body: { result: { message: 'ok' } } }),
  });
  btn('Review What Will Be Deleted').element.click();
  await flush();

  const focusables = [...wrapper.element.querySelectorAll('button:not([disabled]), input:not([disabled]), [href]')];
  focusables[0].focus();
  const wrapBack = keydown('Tab', { shiftKey: true }, focusables[0]);
  assert.equal(wrapBack.defaultPrevented, true);
  assert.equal(document.activeElement, focusables.at(-1));

  wrapper.get('[role="dialog"]').element.focus();
  assert.equal(keydown('Tab', { shiftKey: true }).defaultPrevented, true, 'Shift+Tab from the dialog container wraps too');

  btn('Delete 1 item').element.click();
  await flush(1);
  assert.equal(keydown('Tab').defaultPrevented, false, 'every control is disabled while deleting');
  assert.equal(keydown('x').defaultPrevented, false);
  key(wrapper.get('[role="dialog"]').element, 'Escape');
  assert.equal(wrapper.emitted('close'), undefined);
  g.release();
  await flush();
  assert.equal(wrapper.emitted('close').length, 1);
});

test('a middle control is not intercepted by Tab', async () => {
  await open();
  const focusables = [...wrapper.element.querySelectorAll('button:not([disabled]), input:not([disabled]), [href]')];
  focusables[1].focus();
  assert.equal(keydown('Tab', {}, focusables[1]).defaultPrevented, false);
  assert.equal(keydown('Tab', { shiftKey: true }, focusables[1]).defaultPrevented, false);
});
