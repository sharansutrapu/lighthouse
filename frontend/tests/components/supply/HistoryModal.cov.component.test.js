import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import HistoryModal from '../../../src/features/supply/HistoryModal.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const scan = (id, over = {}) => ({
  id,
  status: 'ok',
  created_at: new Date(Date.now() - (10 - id) * 3600000).toISOString(),
  image_digest: `sha256:${String(id).repeat(64).slice(0, 64)}`,
  counts: { critical: 0, high: 0, medium: 0, low: 0, total: 0 },
  db_updated_at: new Date().toISOString(),
  ...over,
});
const finding = (id) => ({ vulnerability_id: id, package: 'openssl', installed_version: '1.0', fixed_version: '1.1', severity: 'HIGH' });
const IMAGE = 'nginx:1.27';

async function mountHistory(props = {}) {
  const w = h.mount(HistoryModal, { props: { open: true, image: IMAGE, ...props } });
  await flush(6);
  return w;
}

test('a null history answer shows an empty list without an error', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/scans/history': { text: 'null' } });
  await mountHistory();
  assert.equal(q('.supply-error'), null);
  assert.match(bodyText(), /Scan history/);
});

test('scan rows show every severity count, suppressed findings, "None" for a clean scan and fallbacks for missing data', async () => {
  signIn(ADMIN);
  h.mockApi({
    'GET /api/scans/history': {
      body: {
        scans: [
          scan(4, { counts: { critical: 2, high: 3, medium: 4, low: 5, total: 14 }, suppressed_count: 6 }),
          scan(3, { counts: { total: 0 }, image_digest: '', db_updated_at: null }),
        ],
      },
    },
    'GET /api/scans/diff': { body: { new: [], fixed: [], unchanged: [], counts: { new: 0, fixed: 0, unchanged: 0 } } },
  });
  await mountHistory();
  const rows = qa('tbody tr').map((r) => r.textContent.replace(/\s+/g, ' '));
  assert.match(rows[0], /2 Critical/);
  assert.match(rows[0], /3 High/);
  assert.match(rows[0], /4 Med/);
  assert.match(rows[0], /5 Low/);
  assert.match(rows[0], /\(6 suppressed\)/);
  assert.match(rows[1], /None/);
  assert.match(rows[1], /unknown/);
  assert.match(rows[1], /—/);
});

test('two scans with identical findings say nothing was added or fixed', async () => {
  signIn(ADMIN);
  h.mockApi({
    'GET /api/scans/history': { body: { scans: [scan(3), scan(2)] } },
    'GET /api/scans/diff': { body: { new: [], fixed: [], unchanged: [finding('CVE-1')], counts: { new: 0, fixed: 0, unchanged: 1 } } },
  });
  await mountHistory();
  assert.match(bodyText(), /No findings were added or fixed between these scans/);
});

test('a diff whose counts disagree with its lists says there is nothing to list', async () => {
  signIn(ADMIN);
  h.mockApi({
    'GET /api/scans/history': { body: { scans: [scan(3), scan(2)] } },
    'GET /api/scans/diff': { body: { new: [], fixed: [], unchanged: [], counts: { new: 2, fixed: 0, unchanged: 0 } } },
  });
  await mountHistory();
  assert.match(bodyText(), /Nothing to list\./);
});

test('switching to another image while the first history loads shows only the second', async () => {
  signIn(ADMIN);
  const slow = gate();
  h.mockApi({
    'GET /api/scans/history': async (req) => {
      if (req.query.image === 'slow:1') {
        await slow.wait();
        return { body: { scans: [scan(9, { counts: { critical: 99, total: 99 } })] } };
      }
      return { body: { scans: [scan(2, { counts: { high: 1, total: 1 } })] } };
    },
  });
  const w = await mountHistory({ image: 'slow:1' });
  await w.setProps({ image: 'fast:2' });
  await flush(4);
  await slow.open();
  assert.doesNotMatch(bodyText(), /99 Critical/);
  assert.match(bodyText(), /1 High/);
});

test('a comparison that finishes after the image changed is ignored', async () => {
  signIn(ADMIN);
  const slowDiff = gate();
  h.mockApi({
    'GET /api/scans/history': { body: { scans: [scan(3), scan(2)] } },
    'GET /api/scans/diff': async (req) => {
      if (req.query.image === IMAGE) {
        await slowDiff.wait();
        return { body: { new: [finding('CVE-STALE')], fixed: [], unchanged: [], counts: { new: 1, fixed: 0, unchanged: 0 } } };
      }
      return { body: { new: [], fixed: [], unchanged: [], counts: { new: 0, fixed: 0, unchanged: 0 } } };
    },
  });
  const w = await mountHistory();
  await w.setProps({ image: 'other:1' });
  await flush(4);
  await slowDiff.open();
  assert.doesNotMatch(bodyText(), /CVE-STALE/);
});
