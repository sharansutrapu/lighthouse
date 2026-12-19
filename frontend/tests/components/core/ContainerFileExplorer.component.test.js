import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ContainerFileExplorer from '../../../src/components/ContainerFileExplorer.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { admin, signIn, resetSession, byText, key, wrap, gate, held } from './_helpers.js';

const entries = [
  { name: 'etc', path: '/etc', is_dir: true, mode: 'drwxr-xr-x', mod_time: '2024-01-01' },
  { name: 'app.log', path: '/app.log', is_dir: false, size: 2048, mode: '-rw-r--r--', mod_time: '2024-02-02' },
];
const BASE = '/api/containers/abc123';

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  if (confirmState.open) resolveConfirm(false);
  resetSession();
});

const listing = (over = {}) => ({
  [`GET ${BASE}/files`]: (req) => ({ body: { entries: req.query.path === '/etc' ? [{ name: 'hosts', path: '/etc/hosts', is_dir: false, size: 10, mode: '-rw-r--r--' }, { name: 'ssl', path: '/etc/ssl', is_dir: true, mode: 'd' }] : entries } }),
  ...over,
});

async function mountExplorer(routes = listing(), containerId = 'abc123') {
  signIn(admin);
  api = mockApi(routes);
  wrapper = mount(ContainerFileExplorer, { attachTo: document.body, props: { containerId } });
  await flush();
}
const rowsText = () => wrapper.findAll('.file-row').map((r) => r.text());
const crumbs = () => wrapper.findAll('.breadcrumb-chip').map((c) => c.text());
const editor = () => document.body.querySelector('[role="dialog"]');
const textarea = () => wrap(document.body.querySelector('.file-textarea'));
const editorButton = (text) => byText(document.body, '.file-editor-modal .modal-actions button', text);
const openFile = async () => {
  await wrapper.get('button[aria-label="View or edit app.log"]').trigger('click');
  await flush();
};
const fileContent = (body, status = 200) => ({ [`GET ${BASE}/files/content`]: { status, body } });
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });

test('lists the root directory with sizes, modes, dates and a breadcrumb root', async () => {
  await mountExplorer();
  const [list] = api.callsTo('GET', `${BASE}/files`);
  assert.deepEqual(list.query, { path: '/' });
  assert.match(list.headers.authorization, /^Bearer /);
  assert.equal(wrapper.get('.path-badge').text(), '/');
  assert.equal(rowsText().length, 2);
  assert.match(rowsText()[0], /etc/);
  assert.match(rowsText()[0], /—/, 'directories show no size');
  assert.match(rowsText()[1], /2 KB/);
  assert.match(rowsText()[1], /-rw-r--r--/);
  assert.match(rowsText()[1], /2024-02-02/);
  assert.deepEqual(crumbs(), ['/ (root)']);
  assert.equal(wrapper.find('.parent-dir-row').exists(), false, 'no parent row at the root');
  assert.equal(wrapper.findAll('button[aria-label^="Download"]').length, 1, 'only files can be downloaded');
});

test('the container id is URL-encoded in every request', async () => {
  await mountExplorer({ 'GET /api/containers/*': { body: { entries: [] } } }, 'a/b c');
  assert.equal(api.calls[0].path, '/api/containers/a%2Fb%20c/files');
});

test('shows a spinner while loading and an empty-directory message for an empty root', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ [`GET ${BASE}/files`]: held(g, { body: { entries: [] } }) });
  wrapper = mount(ContainerFileExplorer, { attachTo: document.body, props: { containerId: 'abc123' } });
  await flush(1);
  assert.equal(wrapper.get('[role="status"]').attributes('aria-label'), 'Loading files');
  assert.equal(wrapper.get('button[title="Refresh files"]').element.disabled, true);
  g.release();
  await flush();
  assert.match(wrapper.get('.empty-files').text(), /Directory is empty/);
  assert.equal(wrapper.find('[role="status"]').exists(), false);
});

test('listing errors are shown with Retry: server message, fallback, 403 and network failure', async () => {
  await mountExplorer({ [`GET ${BASE}/files`]: { status: 404, body: { error: 'container not found' } } });
  assert.equal(wrapper.get('.explorer-error').attributes('role'), 'alert');
  assert.match(wrapper.get('.explorer-error').text(), /container not found/);
  assert.equal(wrapper.find('.empty-files').exists(), false, 'error replaces the empty message');

  api.restore();
  api = mockApi({ [`GET ${BASE}/files`]: { status: 500, text: 'x' } });
  await wrapper.get('.explorer-error button').trigger('click');
  await flush();
  assert.match(wrapper.get('.explorer-error').text(), /Could not list \/ \(HTTP 500\)\./);

  api.restore();
  api = mockApi({ [`GET ${BASE}/files`]: { status: 403, body: { error: 'file access is not permitted' } } });
  await wrapper.get('.explorer-error button').trigger('click');
  await flush();
  assert.match(wrapper.get('.explorer-error').text(), /file access is not permitted/);

  api.restore();
  api = mockApi({ [`GET ${BASE}/files`]: { networkError: true } });
  await wrapper.get('.explorer-error button').trigger('click');
  await flush();
  assert.match(wrapper.get('.explorer-error').text(), /Could not reach the server to list files\./);

  api.restore();
  api = mockApi(listing());
  await wrapper.get('.explorer-error button').trigger('click');
  await flush();
  assert.equal(wrapper.find('.explorer-error').exists(), false);
  assert.equal(rowsText().length, 2);
});

test('navigating into directories, via breadcrumbs, the parent row and the root chip', async () => {
  await mountExplorer();
  await wrapper.get('.file-row .name-btn').trigger('click');
  await flush();
  assert.deepEqual(api.calls.at(-1).query, { path: '/etc' });
  assert.equal(wrapper.get('.path-badge').text(), '/etc');
  assert.deepEqual(crumbs(), ['/ (root)', 'etc']);
  assert.ok(wrapper.find('.parent-dir-row').exists());

  await wrapper.findAll('.file-row')[1].get('.name-btn').trigger('click');
  await flush();
  assert.equal(wrapper.get('.path-badge').text(), '/etc/ssl');
  assert.deepEqual(crumbs(), ['/ (root)', 'etc', 'ssl']);

  await wrapper.get('.parent-dir-row .name-btn').trigger('click');
  await flush();
  assert.equal(wrapper.get('.path-badge').text(), '/etc');
  await wrapper.get('.parent-dir-row').trigger('click');
  await flush();
  assert.equal(wrapper.get('.path-badge').text(), '/', 'parent of a top-level dir is the root');

  await wrapper.get('.file-row .name-btn').trigger('click');
  await flush();
  await wrapper.findAll('.breadcrumb-chip')[1].trigger('click');
  await flush();
  assert.equal(wrapper.get('.path-badge').text(), '/etc');
  await wrapper.findAll('.breadcrumb-chip')[0].trigger('click');
  await flush();
  assert.equal(wrapper.get('.path-badge').text(), '/');
});

test('an empty subdirectory still offers the way back', async () => {
  await mountExplorer({ [`GET ${BASE}/files`]: (req) => ({ body: { entries: req.query.path === '/' ? [entries[0]] : [] } }) });
  await wrapper.get('.file-row .name-btn').trigger('click');
  await flush();
  assert.ok(wrapper.find('.parent-dir-row').exists());
  assert.equal(wrapper.find('.empty-files').exists(), false);
});

test('Refresh reloads the current directory', async () => {
  await mountExplorer();
  await wrapper.get('button[title="Refresh files"]').trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', `${BASE}/files`).length, 2);
});

test('an older, slower listing never replaces a newer one', async () => {
  const g = gate();
  let n = 0;
  await mountExplorer({
    [`GET ${BASE}/files`]: () => {
      n += 1;
      if (n === 1) return held(g, { body: { entries: [{ name: 'slow-old', path: '/slow-old', is_dir: false }] } })();
      return { body: { entries: [entries[1]] } };
    },
  });
  await wrapper.findAll('.breadcrumb-chip')[0].trigger('click');
  await flush();
  g.release();
  await flush();
  assert.equal(n, 2);
  assert.ok(!wrapper.text().includes('slow-old'));
  assert.match(wrapper.text(), /app\.log/);
});

test('opening a text file loads it into an editable textarea; Save stays disabled until it is changed', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ content: 'hello', size: 5 }) });
  await openFile();
  assert.deepEqual(api.callsTo('GET', `${BASE}/files/content`)[0].query, { path: '/app.log' });
  assert.equal(editor().getAttribute('aria-modal'), 'true');
  assert.equal(document.body.querySelector('#file-editor-title').textContent, '/app.log');
  assert.equal(textarea().element.value, 'hello');
  assert.equal(textarea().element.readOnly, false);
  assert.equal(document.activeElement, textarea().element, 'focus moves into the editor');
  assert.equal(editorButton('Save File').disabled, true);
  await textarea().setValue('hello world');
  assert.equal(editorButton('Save File').disabled, false);
  await textarea().setValue('hello');
  assert.equal(editorButton('Save File').disabled, true, 'reverting the change clears the dirty state');
});

test('saving PUTs the path and content once, toasts, closes the editor and reloads the list', async () => {
  const g = gate();
  await mountExplorer({ ...listing(), ...fileContent({ content: 'a', size: 1 }), [`PUT ${BASE}/files/content`]: held(g, { body: {} }) });
  await openFile();
  await textarea().setValue('a\nb');
  const save = editorButton('Save File');
  save.element.click();
  save.element.click();
  await flush(1);
  assert.equal(editorButton('Saving...').disabled, true);
  assert.equal(editorButton('Cancel').disabled, true);
  key(editor(), 'Escape');
  await flush(1);
  assert.equal(confirmState.open, false, 'cannot close while saving');
  assert.ok(editor());
  g.release();
  await flush();
  const puts = api.callsTo('PUT', `${BASE}/files/content`);
  assert.equal(puts.length, 1);
  assert.deepEqual(puts[0].json, { path: '/app.log', content: 'a\nb' });
  assert.equal(puts[0].headers['content-type'], 'application/json');
  assert.deepEqual(toast(), { title: 'File saved', message: '/app.log', type: 'success' });
  assert.equal(editor(), null);
  assert.equal(api.callsTo('GET', `${BASE}/files`).length, 2);
});

test('save failures keep the editor open with the changes: 403, fallback and network', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ content: 'a', size: 1 }), [`PUT ${BASE}/files/content`]: { status: 403, body: { error: 'container filesystem is read-only' } } });
  await openFile();
  await textarea().setValue('changed');
  editorButton('Save File').element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Save failed', message: 'container filesystem is read-only', type: 'error' });
  assert.ok(editor());
  assert.equal(textarea().element.value, 'changed');
  assert.equal(editorButton('Save File').disabled, false);

  api.restore();
  api = mockApi({ [`PUT ${BASE}/files/content`]: { status: 500, text: 'x' } });
  editorButton('Save File').element.click();
  await flush();
  assert.equal(toast().message, 'HTTP 500');

  api.restore();
  api = mockApi({ [`PUT ${BASE}/files/content`]: { networkError: true } });
  editorButton('Save File').element.click();
  await flush();
  assert.equal(toast().message, 'Could not reach the server.');
});

test('closing a clean editor needs no confirmation; closing a dirty one asks first and Cancel keeps the edits', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ content: 'abc', size: 3 }) });
  await openFile();
  await editorButton('Cancel').trigger('click');
  await flush();
  assert.equal(editor(), null);
  assert.equal(confirmState.open, false);

  await openFile();
  await textarea().setValue('abc!');
  await editorButton('Cancel').trigger('click');
  await flush();
  assert.equal(confirmState.open, true);
  assert.equal(confirmState.title, 'Discard changes?');
  assert.match(confirmState.message, /\/app\.log/);
  resolveConfirm(false);
  await flush();
  assert.ok(editor(), 'declining keeps the editor');
  assert.equal(textarea().element.value, 'abc!');

  key(editor().parentElement, 'Escape');
  await flush();
  assert.equal(confirmState.open, true, 'Escape also asks');
  resolveConfirm(true);
  await flush();
  assert.equal(editor(), null);

  await openFile();
  assert.equal(textarea().element.value, 'abc', 'discarded edits are not remembered');
  await textarea().setValue('zzz');
  await wrap(document.body.querySelector('.file-editor-modal .close-btn')).trigger('click');
  await flush();
  assert.equal(confirmState.open, true);
  resolveConfirm(true);
  await flush();
  assert.equal(editor(), null);
  assert.equal(api.calls.filter((c) => c.method === 'PUT').length, 0, 'discarding sends nothing');
});

test('a backdrop click closes a clean editor', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ content: 'abc', size: 3 }) });
  await openFile();
  editor().parentElement.click();
  await flush();
  assert.equal(editor(), null);
});

test('truncated, oversized and binary files open read-only with a warning', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ content: 'partial', size: 5000000, truncated: true }) });
  await openFile();
  assert.match(document.body.querySelector('.editor-warning').textContent, /2 MiB preview cap \(4\.8 MB\)/);
  assert.equal(textarea().element.readOnly, true);
  assert.equal(editorButton('Save File'), undefined, 'no Save button for read-only content');
  assert.ok(editorButton('Close'));
  await editorButton('Close').trigger('click');
  await flush();
  assert.equal(editor(), null);

  api.restore();
  api = mockApi({ ...listing(), ...fileContent({ content: 'ok', size: 3 * 1024 * 1024 }) });
  await openFile();
  assert.match(document.body.querySelector('.editor-warning').textContent, /preview cap/);
  await editorButton('Close').trigger('click');
  await flush();

  api.restore();
  api = mockApi({ ...listing(), ...fileContent({ content: 'ab\u0000cd', size: 5 }) });
  await openFile();
  assert.match(document.body.querySelector('.editor-warning').textContent, /Binary file detected/);
  assert.equal(textarea().element.readOnly, true);
  await editorButton('Close').trigger('click');
  await flush();

  api.restore();
  api = mockApi({ ...listing(), ...fileContent({ content: 'caf\uFFFD', size: 4 }) });
  await openFile();
  assert.match(document.body.querySelector('.editor-warning').textContent, /Binary file detected/, 'lossy decoding is treated as binary');
});

test('a file that cannot be loaded shows a read-only warning with the server reason', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ error: 'permission denied' }, 403) });
  await openFile();
  assert.match(document.body.querySelector('.editor-warning').textContent, /File could not be loaded\. Editing is disabled\. permission denied/);
  assert.equal(document.body.querySelector('.file-editor-modal .spinner'), null);
  await editorButton('Close').trigger('click');
  await flush();

  api.restore();
  api = mockApi({ ...listing(), [`GET ${BASE}/files/content`]: { networkError: true } });
  await openFile();
  assert.equal(document.body.querySelector('.editor-warning').textContent.trim(), 'File could not be loaded. Editing is disabled.');
});

test('the editor shows a spinner while the file loads', async () => {
  const g = gate();
  await mountExplorer({ ...listing(), [`GET ${BASE}/files/content`]: held(g, { body: { content: 'x', size: 1 } }) });
  await openFile();
  assert.ok(document.body.querySelector('.file-editor-modal [role="status"]'));
  assert.equal(editorButton('Save File'), undefined, 'nothing to save before the content has loaded');
  g.release();
  await flush();
  assert.equal(document.body.querySelector('.file-editor-modal [role="status"]'), null);
});

test('Tab is trapped inside the editor', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ content: 'abc', size: 3 }) });
  await openFile();
  await textarea().setValue('abcd');
  const focusables = [...editor().querySelectorAll('button:not([disabled]), textarea')];
  const last = focusables.at(-1);
  last.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, focusables[0]);
});

test('downloading fetches the file as a blob, offers it as <name>.tar, and releases the object URL', async (t) => {
  const dl = gate();
  await mountExplorer({ ...listing(), [`GET ${BASE}/files/download`]: held(dl, { text: 'TARDATA' }) });
  const created = [];
  const revoked = [];
  const clicked = [];
  const origCreate = URL.createObjectURL;
  const origRevoke = URL.revokeObjectURL;
  const origClick = window.HTMLAnchorElement.prototype.click;
  const origTimeout = globalThis.setTimeout;
  const delayed = [];
  URL.createObjectURL = (blob) => { created.push(blob); return 'blob:fake'; };
  URL.revokeObjectURL = (u) => revoked.push(u);
  window.HTMLAnchorElement.prototype.click = function click() { clicked.push({ href: this.href, download: this.download }); };
  globalThis.setTimeout = (fn, ms, ...rest) => (ms === 10000 ? (delayed.push(fn), 0) : origTimeout(fn, ms, ...rest));
  t.after(() => {
    URL.createObjectURL = origCreate;
    URL.revokeObjectURL = origRevoke;
    window.HTMLAnchorElement.prototype.click = origClick;
    globalThis.setTimeout = origTimeout;
  });
  const btn = wrapper.get('button[aria-label="Download app.log"]');
  btn.element.click();
  btn.element.click();
  await flush(1);
  assert.equal(btn.element.disabled, true, 'disabled while downloading');
  dl.release();
  await flush();
  assert.equal(api.callsTo('GET', `${BASE}/files/download`).length, 1);
  assert.deepEqual(api.callsTo('GET', `${BASE}/files/download`)[0].query, { path: '/app.log' });
  assert.equal(created.length, 1);
  assert.deepEqual(clicked, [{ href: 'blob:fake', download: 'app.log.tar' }]);
  assert.equal(document.body.querySelector('a[download]'), null, 'temporary link is removed');
  assert.equal(btn.element.disabled, false);
  assert.equal(revoked.length, 0);
  delayed[0]();
  assert.deepEqual(revoked, ['blob:fake']);
});

test('download failures show a toast and can be retried: 403 body, fallback, network', async () => {
  await mountExplorer({ ...listing(), [`GET ${BASE}/files/download`]: { status: 403, body: { error: 'download not permitted' } } });
  const btn = wrapper.get('button[aria-label="Download app.log"]');
  await btn.trigger('click');
  await flush();
  assert.deepEqual(toast(), { title: 'Download failed', message: 'download not permitted', type: 'error' });
  assert.equal(btn.element.disabled, false);

  api.restore();
  api = mockApi({ [`GET ${BASE}/files/download`]: { status: 500, text: 'x' } });
  await btn.trigger('click');
  await flush();
  assert.equal(toast().message, 'HTTP 500');

  api.restore();
  api = mockApi({ [`GET ${BASE}/files/download`]: { networkError: true } });
  await btn.trigger('click');
  await flush();
  assert.equal(toast().message, 'Could not reach the server.');
});

const pick = async (file) => {
  const input = wrapper.get('input[type="file"]').element;
  Object.defineProperty(input, 'files', { configurable: true, value: file ? [file] : [] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  return input;
};

test('the Upload button opens the file picker', async () => {
  await mountExplorer();
  let clicked = 0;
  wrapper.get('input[type="file"]').element.click = () => { clicked += 1; };
  await byText(wrapper.element, 'button', 'Upload').trigger('click');
  assert.equal(clicked, 1);
});

test('uploading posts multipart form data with the current directory, then reloads and clears the input', async () => {
  const g = gate();
  await mountExplorer({ ...listing(), [`POST ${BASE}/files/upload`]: held(g, { body: {} }) });
  await wrapper.get('.file-row .name-btn').trigger('click');
  await flush();
  const input = wrapper.get('input[type="file"]').element;
  const file = new File(['payload'], 'notes.txt', { type: 'text/plain' });
  Object.defineProperty(input, 'files', { configurable: true, value: [file] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush(1);
  assert.equal(byText(wrapper.element, 'button', 'Uploading...').disabled, true);
  g.release();
  await flush();
  const posts = api.callsTo('POST', `${BASE}/files/upload`);
  assert.equal(posts.length, 1, 'repeated change events upload once');
  assert.equal(posts[0].body.dir, '/etc');
  assert.equal(posts[0].body.file.name, 'notes.txt');
  assert.deepEqual(toast(), { title: 'Upload complete', message: 'notes.txt was uploaded to /etc', type: 'success' });
  assert.equal(api.callsTo('GET', `${BASE}/files`).length, 3, 'list reloaded after the upload');
  assert.equal(input.value, '');
  assert.ok(byText(wrapper.element, 'button', 'Upload'));
});

test('uploads: no selection sends nothing; files over 100 MB are refused locally; server and network failures are toasted', async () => {
  await mountExplorer({ ...listing(), [`POST ${BASE}/files/upload`]: { status: 413, body: { error: 'file too large for this container' } } });
  await pick(null);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);

  await pick({ name: 'huge.iso', size: 101 * 1024 * 1024 });
  assert.equal(toast().type, 'error');
  assert.equal(toast().message, 'huge.iso is larger than 100 MB.');
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0, 'oversized file is never sent');

  await pick(new File(['x'], 'a.txt'));
  assert.deepEqual(toast(), { title: 'Upload failed', message: 'file too large for this container', type: 'error' });
  assert.equal(byText(wrapper.element, 'button', 'Upload').disabled, false, 're-enabled after failure');

  api.restore();
  api = mockApi({ [`POST ${BASE}/files/upload`]: { status: 500, text: 'x' } });
  await pick(new File(['x'], 'a.txt'));
  assert.equal(toast().message, 'HTTP 500');

  api.restore();
  api = mockApi({ [`POST ${BASE}/files/upload`]: { networkError: true } });
  await pick(new File(['x'], 'a.txt'));
  assert.equal(toast().message, 'Could not reach the server.');
});

test('switching to another container resets the path, closes the editor and reloads', async () => {
  await mountExplorer({ ...listing(), ...fileContent({ content: 'abc', size: 3 }), 'GET /api/containers/other/files': { body: { entries: [{ name: 'only', path: '/only', is_dir: false }] } } });
  await wrapper.get('.file-row .name-btn').trigger('click');
  await flush();
  assert.equal(wrapper.get('.path-badge').text(), '/etc');
  await wrapper.setProps({ containerId: 'other' });
  await flush();
  assert.equal(wrapper.get('.path-badge').text(), '/');
  assert.deepEqual(api.calls.at(-1).query, { path: '/' });
  assert.equal(api.calls.at(-1).path, '/api/containers/other/files');
  assert.match(wrapper.text(), /only/);
  assert.equal(editor(), null);
});

test('responses arriving after unmount are ignored', async () => {
  signIn(admin);
  const g = gate();
  api = mockApi({ [`GET ${BASE}/files`]: held(g, { body: { entries } }) });
  wrapper = mount(ContainerFileExplorer, { attachTo: document.body, props: { containerId: 'abc123' } });
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
});
