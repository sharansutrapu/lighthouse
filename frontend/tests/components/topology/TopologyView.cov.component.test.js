import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import TopologyView from '../../../src/features/topology/TopologyView.vue';
import { harness, signIn, ADMIN, bodyText, q, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

async function mountTopology() {
  await h.mountWithRouter(TopologyView, {});
  await flush();
}

test('a null topology answer says nothing is visible, without an error', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/topology': { text: 'null' } });
  await mountTopology();
  assert.match(bodyText(), /No containers are visible to your account/);
  assert.equal(q('[role="alert"]'), null);
});

test('an edge from a resource that is not listed falls back to its raw id', async () => {
  signIn(ADMIN);
  h.mockApi({
    'GET /api/topology': {
      body: { nodes: [{ id: 'ctr:1', kind: 'container', label: 'web' }], edges: [{ source: 'ghost:7', target: 'ctr:1', kind: 'dependency' }] },
    },
  });
  await mountTopology();
  assert.match(bodyText(), /ghost:7 → web/);
});

test('nodes only: no edges lists no connections', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/topology': { body: { nodes: [{ id: 'ctr:1', kind: 'container', label: 'web' }] } } });
  await mountTopology();
  assert.match(bodyText(), /No connections between the visible resources/);
});
