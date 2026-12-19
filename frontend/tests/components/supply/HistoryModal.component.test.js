import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import HistoryModal from '../../../src/features/supply/HistoryModal.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, key, setChecked, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const scan = (id, over = {}) => ({
  id,
  status: 'ok',
  created_at: new Date(Date.now() - (10 - id) * 3600000).toISOString(),
  image_digest: `sha256:${String(id).repeat(64).slice(0, 64)}`,
  counts: { critical: 0, high: 1, medium: 0, low: 0, total: 1 },
  db_updated_at: new Date().toISOString(),
  ...over,
});
const finding = (id, over = {}) => ({ vulnerability_id: id, package: 'openssl', installed_version: '1.0', fixed_version: '1.1', severity: 'HIGH', primary_url: `https://avd.example/${id}`, priority: 80, kev: true, ...over });
const diffBody = (over = {}) => ({ new: [finding('CVE-2024-0001')], fixed: [finding('CVE-2023-9999', { primary_url: 'javascript:alert(1)', kev: false, priority: 10, fixed_version: '' })], unchanged: [finding('CVE-2022-1111', { kev: false, priority: null })], counts: { new: 1, fixed: 1, unchanged: 1 }, digest_changed: true, ...over });
const IMAGE = 'nginx:1.27';

function routes(over = {}) {
  return {
    'GET /api/scans/history': { body: { scans: [scan(3), scan(2), scan(1, { status: 'error', error: 'trivy crashed', counts: {} })] } },
    'GET /api/scans/diff': { body: diffBody() },
    ...over,
  };
}
async function mountHistory(props = {}) {
  const w = h.mount(HistoryModal, { props: { open: true, image: IMAGE, ...props } });
  await flush(6);
  return w;
}

test('closed: nothing is rendered or requested', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountHistory({ open: false });
  assert.equal(q('[role="dialog"]'), null);
  assert.equal(api.calls.length, 0);
});

test('open: loads the history for the image and compares the two newest successful scans by default', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountHistory();
  assert.deepEqual(api.callsTo('GET', '/api/scans/history')[0].query, { image: IMAGE, limit: '30' });
  assert.deepEqual(api.callsTo('GET', '/api/scans/diff')[0].query, { image: IMAGE, from: '2', to: '3' });
  const text = bodyText();
  assert.match(text, /Scan history/);
  assert.match(text, /nginx:1.27/);
  assert.match(text, /1 High/);
  assert.match(text, /Failed/);
  assert.match(q('.badge-error[title="trivy crashed"]').textContent, /Failed/);
  assert.match(text, /sha256:333333333333…/);
  assert.match(text, /1 new, 1 fixed, 1 unchanged/);
  assert.match(text, /image changed/);
  assert.equal(qa('input[type="checkbox"]').filter((c) => c.checked).length, 2);
  assert.equal(qa('tbody input[type="checkbox"]')[2].disabled, true, 'a failed scan cannot be compared');
});

test('diff rows: links only for http(s) urls, KEV and priority badges, fixed version', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountHistory();
  const list = q('.diff-list');
  const items = qa('li', list);
  assert.equal(items.length, 2, 'unchanged findings are hidden by default');
  assert.match(items[0].textContent, /CVE-2024-0001/);
  assert.match(items[0].textContent, /fix: 1.1/);
  assert.match(items[0].textContent, /KEV/);
  assert.match(items[0].textContent, /Urgent/);
  assert.equal(items[0].querySelector('a').getAttribute('href'), 'https://avd.example/CVE-2024-0001');
  assert.equal(items[0].querySelector('a').getAttribute('rel'), 'noopener noreferrer');
  assert.equal(items[1].querySelector('a'), null, 'a javascript: url must never become a link');
  assert.match(items[1].textContent, /CVE-2023-9999/);
  await setChecked(qa('input[type="checkbox"]').at(-1), true);
  assert.equal(qa('li', q('.diff-list')).length, 3);
  assert.match(bodyText(), /Show unchanged findings \(1\)/);
});

test('an identical pair says nothing was added or fixed; truncation is flagged', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/diff': { body: { new: [], fixed: [], unchanged: [], counts: { new: 0, fixed: 0, unchanged: 0 }, new_truncated: true } } }));
  await mountHistory();
  assert.match(bodyText(), /No findings were added or fixed between these scans\./);
  assert.match(bodyText(), /The list is shortened/);
});

test('only one successful scan: no automatic diff and Compare is disabled with a hint', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'GET /api/scans/history': { body: { scans: [scan(1)] } } }));
  await mountHistory();
  assert.equal(api.callsTo('GET', '/api/scans/diff').length, 0);
  assert.equal(buttonByText('Compare selected').disabled, true);
  assert.match(bodyText(), /Select two successful scans\./);
});

test('picking checkboxes changes the compared pair (older first) and Compare requests it', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ 'GET /api/scans/history': { body: { scans: [scan(4), scan(3), scan(2), scan(1)] } } }));
  await mountHistory();
  const boxes = () => qa('tbody input[type="checkbox"]');
  assert.deepEqual(boxes().map((b) => b.checked), [true, true, false, false]);
  await setChecked(boxes()[3], true);
  assert.deepEqual(boxes().map((b) => b.checked), [true, false, false, true], 'the third pick drops the oldest pick');
  await setChecked(boxes()[0], false);
  assert.equal(buttonByText('Compare selected').disabled, true);
  await setChecked(boxes()[0], true);
  await click(buttonByText('Compare selected'));
  assert.deepEqual(api.callsTo('GET', '/api/scans/diff').at(-1).query, { image: IMAGE, from: '1', to: '4' });
});

test('empty history and errors (403, offline) are shown', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/history': { body: { scans: [] } } }));
  await mountHistory();
  assert.match(bodyText(), /No scans have been stored for this image yet\./);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/history': { status: 403, body: { error: 'Scan history is restricted' } } }));
  await mountHistory();
  assert.match(q('[role="alert"]').textContent, /Scan history is restricted/);
  await h.done();

  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/scans/history': { networkError: true } }));
  await mountHistory();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
});

test('shows a loading state while the history loads', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ 'GET /api/scans/history': async () => { await g.wait(); return { body: { scans: [] } }; } }));
  h.mount(HistoryModal, { props: { open: true, image: IMAGE } });
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading history/);
  await g.open();
  assert.equal(q('[role="status"]'), null);
});

test('diff failures are shown without losing the table; Compare is disabled while comparing', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'fail';
  const api = h.mockApi(routes({
    'GET /api/scans/diff': async () => {
      if (mode === 'slow') { await g.wait(); return { body: diffBody() }; }
      return { status: 404, body: { error: 'scan no longer exists' } };
    },
  }));
  await mountHistory();
  assert.match(q('[role="alert"]').textContent, /scan no longer exists/);
  assert.equal(q('.diff-list'), null);
  assert.ok(q('table'));
  mode = 'slow';
  await click(buttonByText('Compare selected'));
  assert.equal(buttonByText('Comparing…').disabled, true);
  await click(buttonByText('Comparing…'));
  await g.open();
  assert.equal(api.callsTo('GET', '/api/scans/diff').length, 2);
  assert.equal(q('[role="alert"]'), null);
  assert.ok(q('.diff-list'));
});

test('Close, Escape and backdrop click emit close', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  const w = await mountHistory();
  await click(buttonByText('Close'));
  await key(q('[role="dialog"]'), 'Escape');
  q('.modal-overlay').dispatchEvent(new MouseEvent('click', { bubbles: true }));
  await flush();
  assert.equal(w.emitted('close').length, 3);
  q('[role="dialog"]').dispatchEvent(new MouseEvent('click', { bubbles: true }));
  assert.equal(w.emitted('close').length, 3);
});

test('Tab is trapped inside the dialog', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountHistory();
  const dialog = q('[role="dialog"]');
  const items = qa('a[href], button:not([disabled]), input:not([disabled])', dialog);
  items.at(-1).focus();
  await key(dialog, 'Tab');
  assert.equal(document.activeElement, items[0]);
});

test('switching image reloads and a slow answer for the previous image is dropped', async () => {
  signIn(ADMIN);
  const slow = gate();
  const api = h.mockApi(routes({
    'GET /api/scans/history': async (req) => {
      if (req.query.image === 'old:1') { await slow.wait(); return { body: { scans: [scan(9)] } }; }
      return { body: { scans: [scan(5), scan(4)] } };
    },
  }));
  const w = await mountHistory({ image: 'old:1' });
  await w.setProps({ image: 'new:2' });
  await flush(6);
  assert.match(bodyText(), /new:2/);
  assert.equal(api.callsTo('GET', '/api/scans/diff')[0].query.image, 'new:2');
  await slow.open();
  assert.equal(api.callsTo('GET', '/api/scans/diff').length, 1, 'the stale history never triggers a diff');
  assert.equal(qa('tbody tr').length, 2);
});

test('encodes the image name in the query', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountHistory({ image: 'registry.local:5000/team/app:v1&x=1' });
  assert.equal(api.callsTo('GET', '/api/scans/history')[0].query.image, 'registry.local:5000/team/app:v1&x=1');
  assert.deepEqual(Object.keys(api.callsTo('GET', '/api/scans/history')[0].query).sort(), ['image', 'limit']);
});
