import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { nextTick } from 'vue';
import { mount } from '@vue/test-utils';
import ComposeModal from '../../../src/features/container-editor/ComposeModal.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, text, signIn, signOut, gate, waitFor } from './_helpers.js';

const container = { id: 'c1', name: 'web' };
const YAML = 'services:\n  web:\n    image: nginx\n';

let api;
let wrapper;
let restoreClipboard = () => {};

const originalClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
function setClipboard(value) {
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value });
  restoreClipboard = () => {
    if (originalClipboard) Object.defineProperty(navigator, 'clipboard', originalClipboard);
    else delete navigator.clipboard;
  };
}

function setup(route = { body: { yaml: YAML, service: 'web', warnings: ['Secrets became ${DB_PASSWORD}'] } }) {
  signIn();
  api = mockApi({ 'GET /api/containers/:id/compose': route });
  wrapper = mount(ComposeModal, { attachTo: document.body, props: { container } });
}

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  restoreClipboard();
  restoreClipboard = () => {};
  mock.timers.reset();
  signOut();
  resetDom();
});

test('ComposeModal shows a loading state, then the compose file and its notes', async () => {
  const reply = gate();
  setup(async () => {
    await reply.promise;
    return { body: { yaml: YAML, service: 'web', warnings: ['Secrets became ${DB_PASSWORD}'] } };
  });
  await nextTick();
  assert.ok($('[aria-label="Preparing the compose file"]'));
  assert.equal($('pre'), null);
  assert.equal(button('Download').disabled, true);
  assert.equal(button('Copy').disabled, true);

  reply.release();
  await waitFor(() => $('pre'), { label: 'compose file shown' });
  assert.equal($('[aria-label="Preparing the compose file"]'), null);
  assert.equal($('pre').textContent, YAML);
  assert.match($('h2').textContent, /Compose service for web/);
  assert.match($('ul[aria-label="Notes about the export"]').textContent, /Secrets became \$\{DB_PASSWORD\}/);
  assert.equal(button('Download').disabled, false);
  assert.deepEqual(api.calls.map((c) => `${c.method} ${c.path}`), ['GET /api/containers/c1/compose']);
  assert.equal(api.calls[0].headers.authorization.startsWith('Bearer '), true);
});

test('ComposeModal tolerates a reply without warnings and Close emits close', async () => {
  setup({ body: { yaml: YAML } });
  await flush();
  assert.equal($('ul[aria-label="Notes about the export"]'), null);
  button('Close').click();
  assert.equal(wrapper.emitted('close').length, 1);
});

test('ComposeModal shows server errors: 403, 404, 401 and a network failure', async () => {
  const cases = [
    [{ status: 403, body: { error: 'Not allowed to export this container' } }, 'Not allowed to export this container'],
    [{ status: 404, body: { error: 'container not found' } }, 'container not found'],
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ status: 500, text: '' }, 'Request failed (HTTP 500)'],
    [{ networkError: true }, 'The server is unreachable.'],
  ];
  for (const [route, message] of cases) {
    const lost = signIn();
    api = mockApi({ 'GET /api/containers/:id/compose': route });
    wrapper = mount(ComposeModal, { attachTo: document.body, props: { container } });
    await flush();
    const banner = $('[role="alert"]');
    assert.ok(banner, `error shown for ${message}`);
    assert.match(banner.textContent, /The compose file could not be created/);
    assert.match(banner.textContent, new RegExp(message.replace(/[()]/g, '\\$&')));
    assert.equal($('pre'), null);
    assert.equal(button('Copy').disabled, true);
    assert.equal(button('Download').disabled, true);
    if (route.status === 401) assert.equal(lost.count, 1, 'an expired session is reported');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('ComposeModal copies the file to the clipboard and clears the confirmation after 2.5 seconds', async () => {
  const written = [];
  setClipboard({ writeText: async (value) => { written.push(value); } });
  setup();
  await flush();
  mock.timers.enable({ apis: ['setTimeout'] });
  button('Copy').click();
  await nextTick();
  await nextTick();
  assert.deepEqual(written, [YAML]);
  assert.equal($('[role="status"]').textContent, 'Copied to the clipboard.');
  mock.timers.tick(2400);
  await nextTick();
  assert.ok($('[role="status"]'));
  mock.timers.tick(200);
  await nextTick();
  assert.equal($('[role="status"]'), null);
});

test('ComposeModal explains when the clipboard is refused or unavailable', async () => {
  setClipboard({ writeText: async () => { throw new Error('denied'); } });
  setup();
  await flush();
  button('Copy').click();
  await flush();
  assert.match($('p.ce-error[role="alert"]').textContent, /clipboard is not available/);
  assert.equal($('[role="status"]'), null);

  wrapper.unmount();
  api.restore();
  setClipboard(undefined);
  setup();
  await flush();
  button('Copy').click();
  await flush();
  assert.match($('p.ce-error[role="alert"]').textContent, /Select the text and copy it by hand/);
});

test('ComposeModal cancels the pending confirmation timer on unmount', async () => {
  setClipboard({ writeText: async () => {} });
  setup();
  await flush();
  mock.timers.enable({ apis: ['setTimeout'] });
  const cleared = [];
  const clear = globalThis.clearTimeout;
  globalThis.clearTimeout = (handle) => { cleared.push(handle); return clear(handle); };
  try {
    button('Copy').click();
    await nextTick();
    await nextTick();
    const before = cleared.length;
    wrapper.unmount();
    wrapper = null;
    assert.ok(cleared.length > before, 'clearTimeout called when the component unmounts');
  } finally {
    globalThis.clearTimeout = clear;
  }
});

test('ComposeModal downloads <service>.compose.yaml from a temporary object URL and revokes it', async () => {
  const created = [];
  const revoked = [];
  const clicks = [];
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  const originalClick = HTMLAnchorElement.prototype.click;
  URL.createObjectURL = (blob) => { created.push(blob); return 'blob:fake-1'; };
  URL.revokeObjectURL = (url) => { revoked.push(url); };
  HTMLAnchorElement.prototype.click = function click() { clicks.push({ href: this.href, download: this.download, attached: document.body.contains(this) }); };
  try {
    setup({ body: { yaml: YAML, service: 'shop-api' } });
    await flush();
    mock.timers.enable({ apis: ['setTimeout'] });
    button('Download').click();
    assert.equal(created.length, 1);
    assert.equal(created[0].type, 'text/yaml');
    assert.equal(await created[0].text(), YAML);
    assert.deepEqual(clicks, [{ href: 'blob:fake-1', download: 'shop-api.compose.yaml', attached: true }]);
    assert.equal($$('a[download]').length, 0, 'temporary link removed');
    assert.deepEqual(revoked, []);
    mock.timers.tick(1000);
    assert.deepEqual(revoked, ['blob:fake-1']);
  } finally {
    URL.createObjectURL = originalCreate;
    URL.revokeObjectURL = originalRevoke;
    HTMLAnchorElement.prototype.click = originalClick;
  }
});

test('ComposeModal falls back to the container name for the file when the server omits the service', async () => {
  const clicks = [];
  const originalCreate = URL.createObjectURL;
  const originalClick = HTMLAnchorElement.prototype.click;
  URL.createObjectURL = () => 'blob:x';
  URL.revokeObjectURL = () => {};
  HTMLAnchorElement.prototype.click = function click() { clicks.push(this.download); };
  try {
    setup({ body: { yaml: YAML } });
    await flush();
    button('Download').click();
    assert.deepEqual(clicks, ['web.compose.yaml']);
    assert.match(text(), /Compose service for web/);
  } finally {
    URL.createObjectURL = originalCreate;
    HTMLAnchorElement.prototype.click = originalClick;
  }
});
