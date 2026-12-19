import './helpers/dom.js';
import test, { afterEach, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { downloadFromApi } from '../src/features/supply/download.js';
import { mockApi } from './helpers/mockApi.js';
import { resetDom } from './helpers/dom.js';

let api;
let revoked;
let created;
let clicked;
let scheduled;
const original = {};

beforeEach(() => {
  revoked = [];
  created = [];
  clicked = [];
  scheduled = [];
  original.createObjectURL = URL.createObjectURL;
  original.revokeObjectURL = URL.revokeObjectURL;
  original.click = HTMLAnchorElement.prototype.click;
  original.setTimeout = globalThis.setTimeout;
  URL.createObjectURL = (blob) => {
    created.push(blob);
    return 'blob:test/1';
  };
  URL.revokeObjectURL = (url) => revoked.push(url);
  HTMLAnchorElement.prototype.click = function click() {
    clicked.push({ href: this.href, download: this.download, attached: document.body.contains(this) });
  };
});

afterEach(() => {
  URL.createObjectURL = original.createObjectURL;
  URL.revokeObjectURL = original.revokeObjectURL;
  HTMLAnchorElement.prototype.click = original.click;
  globalThis.setTimeout = original.setTimeout;
  api?.restore();
  api = null;
  resetDom();
});

test('downloadFromApi saves the response as a file through a temporary link and releases the URL later', async () => {
  api = mockApi({ 'GET /api/sbom/export': { text: 'sbom-content' } });
  // Capture only the delayed revoke so the test does not wait ten seconds.
  globalThis.setTimeout = (fn, ms, ...rest) => (ms === 10000 ? scheduled.push(fn) : original.setTimeout(fn, ms, ...rest));
  await downloadFromApi('/api/sbom/export', 'sbom.json');

  assert.equal(api.calls[0].headers['x-lighthouse-client'], 'web');
  assert.equal(created.length, 1);
  assert.equal(await created[0].text(), 'sbom-content');
  assert.deepEqual(clicked, [{ href: 'blob:test/1', download: 'sbom.json', attached: true }]);
  assert.equal(document.querySelector('a[download]'), null, 'the link is removed again');
  assert.deepEqual(revoked, [], 'the object URL stays valid while the browser starts the download');
  assert.equal(scheduled.length, 1);
  scheduled[0]();
  assert.deepEqual(revoked, ['blob:test/1']);
});

test('downloadFromApi throws the server message when the request fails and downloads nothing', async () => {
  api = mockApi({ 'GET /api/sbom/export': { status: 403, body: { error: 'not allowed' } } });
  await assert.rejects(() => downloadFromApi('/api/sbom/export', 'x.json'), { message: 'not allowed' });
  assert.equal(created.length, 0);
  assert.equal(clicked.length, 0);
});

test('downloadFromApi falls back to a generic message when the error has no text', async () => {
  api = mockApi({ 'GET /api/sbom/export': { status: 500, text: '' } });
  await assert.rejects(() => downloadFromApi('/api/sbom/export', 'x.json'), { message: 'The download failed.' });
});
