import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import TopologyView from '../../../src/features/topology/TopologyView.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const TOPO = '/api/topology';
const graphBody = () => ({
  nodes: [
    { id: 'ctr:1', kind: 'container', label: 'web', status: 'running' },
    { id: 'ctr:2', kind: 'container', label: 'db', hidden_peers: 2 },
    { id: 'net:front', kind: 'network', label: 'front' },
    { id: 'vol:data', kind: 'volume', label: 'data' },
    { id: 'px:1', kind: 'proxy', label: 'traefik' },
    { id: 'x:1', kind: 'queue', label: 'jobs' },
  ],
  edges: [
    { source: 'ctr:1', target: 'net:front', kind: 'network' },
    { source: 'ctr:2', target: 'vol:data', kind: 'volume', label: 'rw' },
    { source: 'ctr:1', target: 'unknown:9', kind: 'dependency' },
  ],
});
async function mountTopology() {
  const res = await h.mountWithRouter(TopologyView, {});
  await flush();
  return res;
}

test('renders resources grouped by kind with counts, statuses and hidden-peer badges', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`GET ${TOPO}`]: { body: graphBody() } });
  await mountTopology();
  assert.equal(api.calls[0].path, TOPO);
  assert.match(api.calls[0].headers.authorization, /^Bearer /);
  const titles = qa('.lh-grid-4 .lh-card > .lh-subtitle').map((e) => e.textContent.trim());
  assert.deepEqual(titles, ['Containers (2)', 'Networks (1)', 'Volumes (1)', 'Proxies (1)', 'queues (1)']);
  const text = bodyText();
  assert.match(text, /web/);
  assert.match(text, /running/);
  assert.match(text, /\+2 hidden/);
});

test('connections show labels instead of ids, fall back to the raw id, and include labels and kinds', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${TOPO}`]: { body: graphBody() } });
  await mountTopology();
  assert.match(bodyText(), /Connections \(3\)/);
  const rows = qa('.lh-grid-2 .lh-row').map((r) => [r.firstElementChild.textContent.replace(/\s+/g, ' ').trim(), r.lastElementChild.textContent.trim()]);
  assert.deepEqual(rows, [['web → front', 'network'], ['db → data (rw)', 'volume'], ['web → unknown:9', 'dependency']]);
});

test('no edges: explains it; no nodes: explains it and shows no grid', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${TOPO}`]: { body: { nodes: [{ id: 'ctr:1', kind: 'container', label: 'solo' }], edges: [] } } });
  await mountTopology();
  assert.match(bodyText(), /No connections between the visible resources\./);
  await h.done();

  signIn(ADMIN);
  h.mockApi({ [`GET ${TOPO}`]: { body: { nodes: [], edges: [] } } });
  await mountTopology();
  assert.match(bodyText(), /No containers are visible to your account\./);
  assert.equal(q('.lh-grid-4'), null);
});

test('loading status then errors (403, 500, offline); Refresh recovers and keeps showing data', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'err';
  const api = h.mockApi({
    [`GET ${TOPO}`]: async () => {
      await g.wait();
      return mode === 'err' ? { status: 500, body: { error: 'graph builder failed' } } : mode === 'net' ? { networkError: true } : mode === 'forbidden' ? { status: 403, body: { error: 'Forbidden' } } : { body: graphBody() };
    },
  });
  await h.mountWithRouter(TopologyView, {});
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading topology/);
  await g.open();
  assert.match(q('[role="alert"]').textContent, /graph builder failed/);
  mode = 'forbidden';
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /Forbidden/);
  mode = 'net';
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Refresh'));
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('.lh-grid-4 .lh-card').length, 5);
  assert.equal(api.callsTo('GET', TOPO).length, 4);
});

test('links to the diagnostics page', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${TOPO}`]: { body: graphBody() } });
  await mountTopology();
  assert.equal(q('a.lh-btn').getAttribute('href'), '/diagnostics');
});

test('Refresh is disabled while loading', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${TOPO}`]: async () => { await g.wait(); return { body: graphBody() }; } });
  await h.mountWithRouter(TopologyView, {});
  await flush();
  assert.equal(buttonByText('Refreshing…').disabled, true);
  await g.open();
  assert.equal(buttonByText('Refresh').disabled, false);
});

test('unmounting while loading is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${TOPO}`]: async () => { await g.wait(); return { body: graphBody() }; } });
  const { wrapper } = await h.mountWithRouter(TopologyView, {});
  await flush();
  wrapper.unmount();
  await g.open();
});
