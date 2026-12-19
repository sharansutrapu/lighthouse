import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SbomView from '../../../src/features/supply/SbomView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, setValue, setChecked, gate, flush } from '../_shared/_helpers.js';

const h = harness();
const realCreate = URL.createObjectURL;
const realRevoke = URL.revokeObjectURL;
const realAnchorClick = window.HTMLAnchorElement.prototype.click;
const downloads = [];
afterEach(async () => {
  URL.createObjectURL = realCreate;
  URL.revokeObjectURL = realRevoke;
  window.HTMLAnchorElement.prototype.click = realAnchorClick;
  downloads.length = 0;
  await h.done();
});

function stubDownloads() {
  URL.createObjectURL = () => 'blob:fake';
  URL.revokeObjectURL = () => {};
  window.HTMLAnchorElement.prototype.click = function click() { downloads.push({ href: this.href, name: this.download }); };
}

const searchBody = (over = {}) => ({
  package: 'openssl',
  coverage: { containers: 4, with_sbom: 3, without_sbom: 1, by_reference: 1, complete: true },
  results: [
    { container: 'web', image: 'nginx:1.27', match: 'digest', packages: [{ name: 'openssl', version: '3.0.1' }, { name: 'openssl-libs' }] },
    { container: 'web', node_id: 'n2', image: 'nginx:1.27', match: 'reference', packages: [{ name: 'openssl', version: '3.0.2' }] },
  ],
  ...over,
});
const imageBody = (over = {}) => ({
  image: 'nginx:1.27',
  image_digest: 'sha256:' + 'a'.repeat(64),
  generated_at: new Date().toISOString(),
  package_count: 3,
  packages: [
    { name: 'openssl', version: '3.0.1', type: 'deb', purl: 'pkg:deb/debian/openssl@3.0.1' },
    { name: 'lodash', version: '4.17.0', type: 'npm', purl: 'pkg:npm/lodash@4.17.0' },
    { name: 'nover', type: '' },
  ],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/sbom/search': { body: searchBody() },
    'GET /api/sbom/image': { body: imageBody() },
    ...over,
  };
}
async function mountView() {
  const w = h.mount(SbomView);
  await flush();
  return w;
}
const submitSearch = async () => {
  q('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush(6);
};
const imageForm = () => qa('form')[1];
const submitImage = async () => {
  imageForm().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush(6);
};
const tab = (label) => qa('[role="tab"]').find((t) => t.textContent.trim() === label);
const panels = () => qa('.content-wrapper');

test('renders the search tab by default with both tabs', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  assert.equal(tab('Search by Package').getAttribute('aria-selected'), 'true');
  assert.equal(tab('Inspect Image SBOM').getAttribute('aria-selected'), 'false');
  assert.equal(panels()[1].style.display, 'none');
  await click(tab('Inspect Image SBOM'));
  assert.equal(panels()[0].style.display, 'none');
  assert.notEqual(panels()[1].style.display, 'none');
});

test('search validation (negative): empty and malformed package/version send nothing', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  await submitSearch();
  assert.match(bodyText(), /Enter a package name, for example openssl\./);
  await setValue(q('#sbom-package'), 'bad name!');
  await setValue(q('#sbom-version'), '$$$');
  await submitSearch();
  assert.match(bodyText(), /Use letters, digits and \. _ \+ : @ \/ ~ - \(up to 128 characters\)\./);
  assert.match(bodyText(), /end with \* to match any suffix/);
  assert.equal(api.calls.length, 0);
});

test('a valid search sends package, version and exact, then lists results with coverage warnings', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  await setValue(q('#sbom-package'), '  openssl ');
  await setValue(q('#sbom-version'), '3.0.*');
  await setChecked(q('.sbom-check input'), true);
  await submitSearch();
  assert.equal(api.calls.length, 1);
  assert.deepEqual(api.calls[0].query, { package: 'openssl', version: '3.0.*', exact: '1' });
  assert.match(api.calls[0].headers.authorization, /^Bearer /);
  const text = bodyText();
  assert.match(text, /Searched 3 of 4 running containers\./);
  assert.match(text, /1 running container has no SBOM yet/);
  assert.match(text, /1 container on other nodes was matched by image tag only/);
  assert.match(text, /openssl 3\.0\.1/);
  assert.match(text, /openssl-libs/);
  assert.match(text, /Exact image/);
  assert.match(text, /Same image tag/);
  assert.match(text, /n2/);
  assert.equal(qa('.sbom-row').length, 2, 'same container name on two nodes yields two rows');
  assert.ok(q('.sbom-warn'));
});

test('optional filters are omitted from the query when blank', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  await setValue(q('#sbom-package'), 'curl');
  await submitSearch();
  assert.deepEqual(api.calls[0].query, { package: 'curl' });
});

test('no matches, truncation note and a clean coverage line', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/sbom/search': { body: searchBody({ results: [], truncated: true, coverage: { containers: 2, with_sbom: 2 } }) } }));
  await mountView();
  await setValue(q('#sbom-package'), 'openssl');
  await submitSearch();
  assert.match(bodyText(), /No matches/);
  assert.match(bodyText(), /None of the searched containers ship openssl/);
  assert.match(bodyText(), /Only the first results are shown/);
  assert.equal(q('.sbom-warnings'), null);
});

test('search errors (400, 403, offline) replace the results', async () => {
  signIn(ADMIN);
  let mode = 400;
  h.mockApi(routes({
    'GET /api/sbom/search': () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: searchBody() } : { status: mode, body: { error: mode === 400 ? 'invalid package' : 'SBOM search not permitted' } }),
  }));
  await mountView();
  await setValue(q('#sbom-package'), 'openssl');
  await submitSearch();
  assert.match(q('.empty-state-card').textContent, /Search failed/);
  assert.match(q('.empty-state-card').textContent, /invalid package/);
  mode = 403;
  await submitSearch();
  assert.match(q('.empty-state-card').textContent, /not permitted/);
  mode = 'net';
  await submitSearch();
  assert.match(q('.empty-state-card').textContent, /unreachable/);
  mode = 'ok';
  await submitSearch();
  assert.doesNotMatch(bodyText(), /Search failed/);
  assert.equal(qa('.sbom-row').length, 2);
});

test('the Search button is disabled while searching and a second submit is ignored', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ 'GET /api/sbom/search': async () => { await g.wait(); return { body: searchBody() }; } }));
  await mountView();
  await setValue(q('#sbom-package'), 'openssl');
  await submitSearch();
  assert.equal(buttonByText('Searching…').disabled, true);
  await submitSearch();
  await g.open();
  assert.equal(api.calls.length, 1);
  assert.equal(qa('.sbom-row').length, 2);
});

test('Inspect SBOM on a result switches tabs, fills the image and loads it', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  await setValue(q('#sbom-package'), 'openssl');
  await submitSearch();
  await click(buttonByText('Inspect SBOM'));
  assert.equal(tab('Inspect Image SBOM').getAttribute('aria-selected'), 'true');
  assert.equal(q('#sbom-image').value, 'nginx:1.27');
  assert.deepEqual(api.callsTo('GET', '/api/sbom/image')[0].query, { image: 'nginx:1.27' });
  assert.match(bodyText(), /sha256:aaaaaaaaaaaa…/);
  assert.match(bodyText(), /Generated\s*just now/);
});

test('image form validation (negative): empty, spaces and too long', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountView();
  await submitImage();
  assert.match(bodyText(), /Enter an image reference, for example nginx:1\.27\./);
  await setValue(q('#sbom-image'), 'nginx 1.27');
  await submitImage();
  assert.match(bodyText(), /cannot contain spaces/);
  await setValue(q('#sbom-image'), 'x'.repeat(513));
  await submitImage();
  assert.match(bodyText(), /under 512 characters/);
  assert.equal(api.calls.length, 0);
  await click(buttonByText('Download CycloneDX'));
  assert.equal(api.calls.length, 0, 'download validates too');
});

test('image SBOM lists packages; filters by text and type; counts update', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  await setValue(q('#sbom-image'), 'nginx:1.27');
  await submitImage();
  assert.match(bodyText(), /3 of 3 shown/);
  assert.equal(qa('.sbom-table tbody tr').length, 3);
  assert.match(bodyText(), /pkg:deb\/debian\/openssl@3\.0\.1/);
  await setValue(q('input[aria-label="Filter image packages"]'), 'lodash');
  assert.match(bodyText(), /1 of 3 shown/);
  await setValue(q('input[aria-label="Filter image packages"]'), 'zzz');
  assert.match(bodyText(), /No matching packages/);
  await setValue(q('input[aria-label="Filter image packages"]'), '');
  assert.deepEqual(qa('option', q('select[aria-label="Filter by package type"]')).map((o) => o.value), ['all', 'deb', 'npm']);
  await setValue(q('select[aria-label="Filter by package type"]'), 'npm');
  assert.match(bodyText(), /1 of 3 shown/);
});

test('a truncated package list tells the user to download the CycloneDX file', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/sbom/image': { body: imageBody({ packages_truncated: true }) } }));
  await mountView();
  await setValue(q('#sbom-image'), 'nginx:1.27');
  await submitImage();
  assert.match(bodyText(), /Only the first 3 packages are listed here/);
});

test('image SBOM errors (404, 403, offline) are shown; a new success clears them', async () => {
  signIn(ADMIN);
  let mode = 404;
  h.mockApi(routes({
    'GET /api/sbom/image': () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: imageBody() } : { status: mode, body: { error: mode === 404 ? 'No SBOM stored for this image' : 'Forbidden' } }),
  }));
  await mountView();
  await setValue(q('#sbom-image'), 'nginx:1.27');
  await submitImage();
  assert.match(bodyText(), /SBOM unavailable/);
  assert.match(bodyText(), /No SBOM stored for this image/);
  mode = 403;
  await submitImage();
  assert.match(bodyText(), /Forbidden/);
  mode = 'net';
  await submitImage();
  assert.match(bodyText(), /unreachable/);
  mode = 'ok';
  await submitImage();
  assert.doesNotMatch(bodyText(), /SBOM unavailable/);
  assert.equal(qa('.sbom-table tbody tr').length, 3);
});

test('a slow older image answer cannot replace a newer one', async () => {
  signIn(ADMIN);
  const slow = gate();
  h.mockApi(routes({
    'GET /api/sbom/image': async (req) => {
      if (req.query.image === 'old:1') { await slow.wait(); return { body: imageBody({ image: 'old:1' }) }; }
      return { body: imageBody({ image: 'new:2' }) };
    },
  }));
  await mountView();
  await setValue(q('#sbom-image'), 'old:1');
  await submitImage();
  await setValue(q('#sbom-image'), 'new:2');
  await submitImage();
  await slow.open();
  assert.match(panels()[1].textContent, /new:2/);
  assert.doesNotMatch(panels()[1].textContent, /old:1/);
});

test('Download CycloneDX fetches the authenticated file under a safe name and toasts', async () => {
  signIn(ADMIN);
  stubDownloads();
  const api = h.mockApi(routes({ 'GET /api/sbom/image': (req) => ({ body: req.query.format === 'cyclonedx' ? { bomFormat: 'CycloneDX' } : imageBody() }) }));
  await mountView();
  await setValue(q('#sbom-image'), 'registry.local:5000/team/app:v1');
  await click(buttonByText('Download CycloneDX'));
  assert.deepEqual(api.callsTo('GET', '/api/sbom/image')[0].query, { image: 'registry.local:5000/team/app:v1', format: 'cyclonedx' });
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].name, 'lighthouse-sbom-registry.local-5000-team-app-v1.cdx.json');
  assert.equal(sharedState.toast.title, 'SBOM Downloaded');
});

test('a failed download shows the server message and re-enables the button; double clicks send one request', async () => {
  signIn(ADMIN);
  stubDownloads();
  const g = gate();
  let fail = true;
  const api = h.mockApi(routes({
    'GET /api/sbom/image': async () => { await g.wait(); return fail ? { status: 404, body: { error: 'No SBOM stored' } } : { body: {} }; },
  }));
  await mountView();
  await setValue(q('#sbom-image'), 'nginx:1.27');
  await click(buttonByText('Download CycloneDX'));
  assert.equal(buttonByText('Downloading…').disabled, true);
  await click(buttonByText('Downloading…'));
  await g.open();
  assert.equal(api.callsTo('GET', '/api/sbom/image').length, 1);
  assert.equal(downloads.length, 0);
  assert.equal(sharedState.toast.title, 'Download Failed');
  assert.equal(sharedState.toast.message, 'No SBOM stored');
  assert.equal(buttonByText('Download CycloneDX').disabled, false);
  fail = false;
});
