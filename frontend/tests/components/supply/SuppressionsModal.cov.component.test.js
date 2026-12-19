import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SuppressionsModal from '../../../src/features/supply/SuppressionsModal.vue';
import { harness, signIn, ADMIN, q, qa, buttonByText, click, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const sup = (over = {}) => ({
  id: 1,
  vuln_id: 'CVE-2024-0001',
  scope: 'image',
  image: 'nginx:1.27',
  reason: 'not reachable',
  owner: 'alice',
  created_by: 'bob',
  expires_at: new Date(Date.now() + 864000000).toISOString(),
  can_edit: true,
  ...over,
});
const listBody = (list, extra = {}) => ({ suppressions: list, can_create: true, can_global: true, ...extra });
const routes = (over = {}) => ({
  'GET /api/scans/suppressions': { body: listBody([sup()]) },
  'GET /api/scans/intel': { body: { updated_at: new Date().toISOString(), entries: 1, kev_entries: 1 } },
  ...over,
});
async function mountModal(props = {}) {
  const w = h.mount(SuppressionsModal, { props: { open: true, isAdmin: true, ...props } });
  await flush(6);
  return w;
}

test('a null list answer shows an empty list without an error', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/suppressions': { text: 'null' } }));
  await mountModal();
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('tbody tr').length, 0);
});

test('a row without owner, creator, scope or a usable expiry shows dashes and the neutral badge', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/scans/suppressions': { body: listBody([sup({ owner: '', created_by: '', scope: null, expires_at: 'garbage' })]) },
  }));
  await mountModal();
  const row = qa('tbody tr')[0];
  assert.match(row.textContent, /—/);
  assert.ok(row.querySelector('.badge-dim'));
});

test('team-scoped suppressions use the warning badge and global ones the error badge', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/scans/suppressions': { body: listBody([sup({ id: 1, scope: 'team' }), sup({ id: 2, vuln_id: 'CVE-2024-0002', scope: 'global' })]) },
  }));
  await mountModal();
  const rows = qa('tbody tr');
  assert.ok(rows[0].querySelector('.badge-warning'));
  assert.ok(rows[1].querySelector('.badge-error'));
});

test('Import OpenVEX opens the file picker', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountModal();
  const input = q('input[type="file"]');
  let clicked = 0;
  input.addEventListener('click', () => { clicked += 1; });
  await click(buttonByText('Import OpenVEX'));
  assert.equal(clicked, 1);
});

test('a file that cannot be read is reported as invalid and nothing is uploaded', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountModal();
  const input = q('input[type="file"]');
  const unreadable = { size: 5, text: () => Promise.reject(new Error('disk error')) };
  Object.defineProperty(input, 'files', { configurable: true, value: [unreadable] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.equal(api.callsTo('POST', '/api/scans/vex').length, 0);
  assert.ok(q('.sup-banner-err'), 'the empty read is reported as an invalid document');
});

test('choosing no file does nothing', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountModal();
  const input = q('input[type="file"]');
  Object.defineProperty(input, 'files', { configurable: true, value: [] });
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.equal(api.callsTo('POST', '/api/scans/vex').length, 0);
});
