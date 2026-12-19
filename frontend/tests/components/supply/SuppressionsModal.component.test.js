import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SuppressionsModal from '../../../src/features/supply/SuppressionsModal.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, key, setValue, setChecked, gate, flush } from '../_shared/_helpers.js';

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

const day = 86400000;
const sup = (over = {}) => ({
  id: 1,
  vuln_id: 'CVE-2024-0001',
  scope: 'image',
  image: 'nginx:1.27',
  reason: 'not reachable',
  owner: 'alice',
  created_by: 'bob',
  expires_at: new Date(Date.now() + 10 * day + 3600000).toISOString(),
  can_edit: true,
  ...over,
});
const listBody = (list, extra = {}) => ({ suppressions: list, can_create: true, can_global: true, ...extra });
const intel = (over = {}) => ({ updated_at: new Date().toISOString(), entries: 1200, kev_entries: 30, ...over });

function routes(over = {}) {
  return {
    'GET /api/scans/suppressions': { body: listBody([sup()]) },
    'GET /api/scans/intel': { body: intel() },
    ...over,
  };
}
async function mountModal(props = {}) {
  const w = h.mount(SuppressionsModal, { props: { open: true, isAdmin: true, ...props } });
  await flush(6);
  return w;
}
const dialog = () => q('.sup-modal');

test('closed: nothing rendered and nothing requested', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountModal({ open: false });
  assert.equal(dialog(), null);
  assert.equal(api.calls.length, 0);
});

test('opening loads suppressions and exploit intel and renders the rows', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/scans/suppressions': { body: listBody([
      sup(),
      sup({ id: 2, vuln_id: 'CVE-2024-0002', scope: 'global', owner: '', created_by: 'root', can_edit: false }),
      sup({ id: 3, vuln_id: 'CVE-2024-0003', scope: 'team', team_id: 4, can_edit: true }),
    ]) },
  }));
  await mountModal();
  assert.deepEqual(api.calls.map((c) => c.path).sort(), ['/api/scans/intel', '/api/scans/suppressions']);
  assert.equal(api.callsTo('GET', '/api/scans/suppressions')[0].query.include_expired, undefined);
  const text = bodyText();
  assert.match(text, /CVE-2024-0001/);
  assert.match(text, /nginx:1.27/);
  assert.match(text, /Every image/);
  assert.match(text, /Team #4/);
  assert.match(text, /expires in 10 days/);
  assert.match(text, /by bob/);
  assert.match(text, /Read-only/);
  assert.equal(qa('button').filter((b) => b.textContent.trim() === 'Revoke').length, 2);
  assert.match(text, /Exploit data \(EPSS and KEV\) updated just now: 1,200 CVEs tracked, 30 known exploited/);
});

test('loading, empty, error (403 and offline) states', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'empty';
  h.mockApi(routes({
    'GET /api/scans/suppressions': async () => {
      await g.wait();
      return mode === 'empty' ? { body: listBody([]) } : mode === 'forbidden' ? { status: 403, body: { error: 'No access' } } : { networkError: true };
    },
  }));
  h.mount(SuppressionsModal, { props: { open: true, isAdmin: true } });
  await flush();
  assert.match(bodyText(), /Loading suppressions/);
  await g.open();
  assert.match(bodyText(), /No active suppressions\./);
  mode = 'forbidden';
  await setChecked(q('.sup-check input'), true);
  assert.match(q('.sup-err').textContent, /No access/);
  mode = 'net';
  await setChecked(q('.sup-check input'), false);
  assert.match(q('.sup-err').textContent, /unreachable/);
});

test('search and scope filters work locally; include-expired reloads with the flag', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/scans/suppressions': (req) => ({
      body: listBody([
        sup({ id: 1, vuln_id: 'CVE-2024-0001', reason: 'alpha' }),
        sup({ id: 2, vuln_id: 'CVE-2024-0002', scope: 'global', reason: 'beta' }),
        ...(req.query.include_expired ? [sup({ id: 3, vuln_id: 'CVE-2020-0003', expires_at: new Date(Date.now() - 3 * day).toISOString(), reason: 'old' })] : []),
      ]),
    }),
  }));
  await mountModal();
  assert.doesNotMatch(bodyText(), /CVE-2020-0003/);
  await setValue(q('input[aria-label="Filter suppressions"]'), 'beta');
  assert.doesNotMatch(bodyText(), /CVE-2024-0001/);
  assert.match(bodyText(), /CVE-2024-0002/);
  await setValue(q('input[aria-label="Filter suppressions"]'), 'nothing-matches');
  assert.match(bodyText(), /No suppressions match the current filter\./);
  await setValue(q('input[aria-label="Filter suppressions"]'), '');
  await setValue(q('select[aria-label="Filter by scope"]'), 'global');
  assert.doesNotMatch(bodyText(), /CVE-2024-0001/);
  await setValue(q('select[aria-label="Filter by scope"]'), 'all');
  assert.equal(api.callsTo('GET', '/api/scans/suppressions').length, 1, 'filters do not refetch');

  await setChecked(q('.sup-check input'), true);
  assert.equal(api.callsTo('GET', '/api/scans/suppressions').at(-1).query.include_expired, '1');
  assert.match(bodyText(), /CVE-2020-0003/);
  assert.match(bodyText(), /Expired/);
  assert.match(bodyText(), /expired 3 days ago/);
});

test('exploit intel status: never downloaded, stale, with a last error; unknown failure leaves the list intact', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/intel': { body: { updated_at: '0001-01-01T00:00:00Z', last_error: 'dns failure' } } }));
  await mountModal();
  assert.match(bodyText(), /has not been downloaded yet/);
  assert.match(bodyText(), /Last feed error: dns failure/);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/intel': { body: intel({ updated_at: new Date(Date.now() - 10 * day).toISOString() }) } }));
  await mountModal();
  assert.match(bodyText(), /Exploit data is out of date/);
  assert.ok(q('.sup-intel-warn'));
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/intel': { status: 500, body: {} } }));
  await mountModal();
  assert.match(bodyText(), /CVE-2024-0001/);
});

test('Refresh feeds is admin-only; success reloads intel and emits changed; failures toast (429 as warning)', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  await mountModal({ isAdmin: false });
  assert.equal(buttonByText('Refresh feeds'), undefined);
  await h.done();

  signIn(ADMIN);
  const g = gate();
  let res = { body: {} };
  const api = h.mockApi(routes({ 'POST /api/scans/intel/refresh': async () => { await g.wait(); return res; } }));
  const w = await mountModal();
  await click(buttonByText('Refresh feeds'));
  assert.equal(buttonByText('Refreshing…').disabled, true);
  await click(buttonByText('Refreshing…'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/scans/intel/refresh').length, 1);
  assert.equal(sharedState.toast.title, 'Exploit feeds refreshed');
  assert.equal(w.emitted('changed').length, 1);
  assert.equal(api.callsTo('GET', '/api/scans/intel').length, 2);

  res = { status: 429, body: { error: 'Slow down' } };
  await click(buttonByText('Refresh feeds'));
  assert.equal(sharedState.toast.title, 'Feed refresh failed');
  assert.equal(sharedState.toast.type, 'warning');
  res = { status: 500, body: { error: 'feed broke' } };
  await click(buttonByText('Refresh feeds'));
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'feed broke');
  assert.equal(w.emitted('changed').length, 1);
});

test('revoke: DELETE once with the encoded id, disabled meanwhile, reload and changed; failure toasts and keeps the row', async () => {
  signIn(ADMIN);
  const g = gate();
  let fail = false;
  let listed = [sup({ id: 'a/b' })];
  const api = h.mockApi(routes({
    'GET /api/scans/suppressions': () => ({ body: listBody(listed) }),
    'DELETE /api/scans/suppressions/*': async () => { await g.wait(); return fail ? { status: 403, body: { error: 'Not yours' } } : { status: 204 }; },
  }));
  const w = await mountModal();
  await click(buttonByText('Revoke'));
  assert.equal(buttonByText('Revoking…').disabled, true);
  await click(buttonByText('Revoking…'));
  listed = [];
  await g.open();
  assert.equal(api.callsTo('DELETE', '/api/scans/suppressions/a%2Fb').length, 1);
  assert.equal(sharedState.toast.title, 'Suppression revoked');
  assert.match(bodyText(), /No active suppressions/);
  assert.equal(w.emitted('changed').length, 1);

  listed = [sup({ id: 9 })];
  await w.setProps({ open: false });
  await w.setProps({ open: true });
  await flush(6);
  fail = true;
  await click(buttonByText('Revoke'));
  assert.equal(sharedState.toast.title, 'Could not revoke');
  assert.equal(sharedState.toast.message, 'Not yours');
  assert.match(bodyText(), /CVE-2024-0001/);
  assert.equal(w.emitted('changed').length, 1);
});

test('New suppression is available only when the server says so, opens the nested dialog and reloads after save', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/suppressions': { body: listBody([sup()], { can_create: false }) } }));
  await mountModal();
  assert.equal(buttonByText('New suppression'), undefined);
  await h.done();

  signIn(ADMIN);
  let n = 0;
  const api = h.mockApi(routes({
    'GET /api/scans/suppressions': () => ({ body: listBody(n++ === 0 ? [sup()] : [sup(), sup({ id: 2, vuln_id: 'CVE-2024-7777' })]) }),
    'POST /api/scans/suppressions': { status: 201, body: { id: 2, vuln_id: 'CVE-2024-7777' } },
  }));
  const w = await mountModal();
  await click(buttonByText('New suppression'));
  assert.equal(qa('[role="dialog"]').length, 2);
  assert.equal(qa('input[type="radio"]').length, 2, 'admin may choose "Every image"');

  // Escape inside the nested dialog must not close the modal underneath.
  await key(q('form[role="dialog"]'), 'Escape');
  assert.equal(w.emitted('close')?.length ?? 0, 0);
  assert.equal(qa('[role="dialog"]').length, 1);

  await click(buttonByText('New suppression'));
  await setValue(q('input[placeholder="CVE-2024-12345"]'), 'CVE-2024-7777');
  await setValue(q('textarea'), 'accepted risk');
  q('form[role="dialog"]').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush(6);
  assert.equal(api.callsTo('POST', '/api/scans/suppressions').length, 1);
  assert.equal(qa('[role="dialog"]').length, 1);
  assert.match(bodyText(), /CVE-2024-7777/);
  assert.equal(w.emitted('changed').length, 1);
});

test('Close button, Escape and backdrop click emit close; clicking inside does not', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  const w = await mountModal();
  await click(buttonByText('Close'));
  await key(dialog(), 'Escape');
  q('.modal-overlay').dispatchEvent(new MouseEvent('click', { bubbles: true }));
  await flush();
  assert.equal(w.emitted('close').length, 3);
  dialog().dispatchEvent(new MouseEvent('click', { bubbles: true }));
  assert.equal(w.emitted('close').length, 3);
});

test('reopening resets filters and reloads', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  const w = await mountModal();
  await setValue(q('input[aria-label="Filter suppressions"]'), 'zzz');
  await w.setProps({ open: false });
  await w.setProps({ open: true });
  await flush(6);
  assert.equal(q('input[aria-label="Filter suppressions"]').value, '');
  assert.equal(api.callsTo('GET', '/api/scans/suppressions').length, 2);
});

test('OpenVEX buttons need admin or global permission', async () => {
  signIn(VIEWER);
  h.mockApi(routes({ 'GET /api/scans/suppressions': { body: listBody([sup()], { can_global: false }) } }));
  await mountModal({ isAdmin: false });
  assert.equal(buttonByText('Export OpenVEX'), undefined);
  assert.equal(buttonByText('Import OpenVEX'), undefined);
  await h.done();

  signIn(VIEWER);
  h.mockApi(routes({ 'GET /api/scans/suppressions': { body: listBody([sup()], { can_global: true }) } }));
  await mountModal({ isAdmin: false });
  assert.ok(buttonByText('Export OpenVEX'));
});

test('export downloads the authenticated file; a failed export toasts the server error', async () => {
  signIn(ADMIN);
  stubDownloads();
  let fail = false;
  const api = h.mockApi(routes({ 'GET /api/scans/vex': () => (fail ? { status: 403, body: { error: 'VEX export denied' } } : { body: { '@context': 'openvex' } }) }));
  await mountModal();
  await click(buttonByText('Export OpenVEX'));
  assert.equal(api.callsTo('GET', '/api/scans/vex').length, 1);
  assert.match(api.callsTo('GET', '/api/scans/vex')[0].headers.authorization, /^Bearer /);
  assert.equal(downloads.length, 1);
  assert.match(downloads[0].name, /^lighthouse-\d{4}-\d{2}-\d{2}\.openvex\.json$/);
  assert.equal(downloads[0].href, 'blob:fake');
  assert.equal(sharedState.toast.title, 'OpenVEX exported');

  fail = true;
  await click(buttonByText('Export OpenVEX'));
  assert.equal(downloads.length, 1);
  assert.equal(sharedState.toast.title, 'Export failed');
  assert.equal(sharedState.toast.message, 'VEX export denied');
  assert.equal(buttonByText('Export OpenVEX').disabled, false);
});

async function pickFile(text, name = 'vex.json') {
  const input = q('input[type="file"]');
  const file = new File([text], name, { type: 'application/json' });
  Object.defineProperty(input, 'files', { configurable: true, value: [file] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush(8);
  return input;
}

test('import: invalid JSON, non-object JSON and oversize files are rejected locally with a banner', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountModal();
  await pickFile('not json');
  assert.match(q('.sup-banner-err').textContent, /not valid JSON/);
  await pickFile('[1,2]');
  assert.match(q('.sup-banner-err').textContent, /is a JSON object/);
  await pickFile(JSON.stringify({ pad: 'x'.repeat((1 << 20) + 10) }));
  assert.match(q('.sup-banner-err').textContent, /larger than 1 MiB/);
  assert.equal(api.callsTo('POST', '/api/scans/vex').length, 0);
});

test('import: posts the document with the chosen expiry, shows the summary, reloads and emits changed', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ 'POST /api/scans/vex': async () => { await g.wait(); return { body: { created: 2, skipped: ['x'] } }; } }));
  const w = await mountModal();
  await setValue(q('select[aria-label="OpenVEX import expiry"]'), '30');
  const input = await pickFile(JSON.stringify({ '@context': 'openvex', statements: [] }));
  assert.equal(input.value, '', 'the file input is reset so the same file can be picked again');
  assert.equal(buttonByText('Importing…').disabled, true);
  await g.open();
  const [post] = api.callsTo('POST', '/api/scans/vex');
  assert.equal(post.query.expires_in_days, '30');
  assert.deepEqual(post.json, { '@context': 'openvex', statements: [] });
  assert.match(q('.sup-banner-ok').textContent, /Created 2 suppressions; 1 skipped\./);
  assert.equal(sharedState.toast.title, 'OpenVEX imported');
  assert.equal(w.emitted('changed').length, 1);
  assert.equal(api.callsTo('GET', '/api/scans/suppressions').length, 2);
});

test('import: a server rejection is shown in the banner and nothing changes', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'POST /api/scans/vex': { status: 400, body: { error: 'unsupported VEX version' } } }));
  const w = await mountModal();
  await pickFile('{"a":1}');
  assert.match(q('.sup-banner-err').textContent, /unsupported VEX version/);
  assert.equal(w.emitted('changed'), undefined);
  assert.equal(api.callsTo('GET', '/api/scans/suppressions').length, 1);
  assert.equal(buttonByText('Import OpenVEX').disabled, false);
});

test('selecting no file does nothing', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountModal();
  const input = q('input[type="file"]');
  Object.defineProperty(input, 'files', { configurable: true, value: [] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.equal(api.callsTo('POST', '/api/scans/vex').length, 0);
});

test('a slow older list answer cannot replace the latest one', async () => {
  signIn(ADMIN);
  const slow = gate();
  h.mockApi(routes({
    'GET /api/scans/suppressions': async (req) => {
      if (!req.query.include_expired && slow.second) await slow.wait();
      return { body: listBody([sup({ vuln_id: req.query.include_expired ? 'CVE-NEW-0001' : 'CVE-OLD-0001' })]) };
    },
  }));
  const w = await mountModal();
  slow.second = true;
  await setChecked(q('.sup-check input'), true);
  await setChecked(q('.sup-check input'), false);
  await setChecked(q('.sup-check input'), true);
  await slow.open();
  assert.match(bodyText(), /CVE-NEW-0001/);
  assert.doesNotMatch(bodyText(), /CVE-OLD-0001/);
  assert.ok(w);
});
