import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import ContainerBlastRadiusCard from '../../../src/features/topology/ContainerBlastRadiusCard.vue';
import { harness, signIn, ADMIN, bodyText, q, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const IMPACT = '/api/topology/impact';
const impact = (over = {}) => ({ severity: 'high', shared_networks: ['frontend', 'backend'], shared_volumes: [], affected_peers: ['db'], dependent_peers: ['worker', 'cron'], hidden_peer_count: 0, ...over });
const mountCard = async (container) => {
  const w = h.mount(ContainerBlastRadiusCard, { props: { container } });
  await flush();
  return w;
};

test('requests the impact for the container id and renders severity and peer lists', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`GET ${IMPACT}`]: { body: impact() } });
  await mountCard({ id: 'abc/12', name: 'web' });
  assert.equal(api.calls[0].query.id, 'abc/12');
  assert.match(api.calls[0].headers.authorization, /^Bearer /);
  const text = bodyText();
  assert.match(text, /Blast Radius/);
  assert.match(text, /Shared networks: frontend, backend/);
  assert.match(text, /Shared volumes: none/);
  assert.match(text, /Affected peers: db/);
  assert.match(text, /Dependents: worker, cron/);
  assert.ok(q('.lh-badge-danger'));
  assert.doesNotMatch(bodyText(), /not visible to your account/);
});

test('severity colours: medium warns, low or missing is ok; hidden peers are disclosed', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${IMPACT}`]: { body: impact({ severity: 'medium', hidden_peer_count: 3, shared_networks: null }) } });
  await mountCard({ id: 'c1' });
  assert.ok(q('.lh-badge-warn'));
  assert.match(bodyText(), /\+3 more not visible to your account\./);
  assert.match(bodyText(), /Shared networks: none/);
  await h.done();

  signIn(ADMIN);
  h.mockApi({ [`GET ${IMPACT}`]: { body: impact({ severity: '' }) } });
  await mountCard({ id: 'c1' });
  assert.ok(q('.lh-badge-ok'));
  assert.match(q('.lh-badge-ok').textContent, /low/);
});

test('renders nothing without a container id, for remote containers, and on errors', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`GET ${IMPACT}`]: { body: impact() } });
  await mountCard(null);
  await mountCard({ name: 'no-id' });
  await mountCard({ id: 'r1', is_remote: true });
  assert.equal(q('.lh-card'), null);
  assert.equal(api.calls.length, 0);
  await h.done();

  for (const route of [{ status: 403, body: { error: 'Forbidden' } }, { status: 500, body: {} }, { networkError: true }]) {
    signIn(ADMIN);
    h.mockApi({ [`GET ${IMPACT}`]: route });
    await mountCard({ id: 'c1' });
    assert.equal(q('.lh-card'), null);
    await h.done();
  }
});

test('slot contract: the container-detail context key is `container`', async () => {
  const { default: feature } = await import('../../../src/features/topology/index.js');
  const entry = feature.slots.find((s) => s.slot === 'container-detail');
  assert.equal(entry.component, ContainerBlastRadiusCard);
  assert.ok('container' in ContainerBlastRadiusCard.props);
});

test('a different container reloads; the previous card disappears while loading; stale answers are ignored', async () => {
  signIn(ADMIN);
  const slow = gate();
  const api = h.mockApi({
    [`GET ${IMPACT}`]: async (req) => {
      if (req.query.id === 'old') { await slow.wait(); return { body: impact({ affected_peers: ['STALE'] }) }; }
      return { body: impact({ affected_peers: ['fresh'] }) };
    },
  });
  const w = await mountCard({ id: 'first' });
  assert.match(bodyText(), /Affected peers: fresh/);
  await w.setProps({ container: { id: 'old' } });
  assert.equal(q('.lh-card'), null, 'the report of the previous container is cleared immediately');
  await w.setProps({ container: { id: 'second' } });
  await flush();
  assert.match(bodyText(), /Affected peers: fresh/);
  await slow.open();
  assert.doesNotMatch(bodyText(), /STALE/);
  assert.deepEqual(api.calls.map((c) => c.query.id), ['first', 'old', 'second']);
});

test('switching to a remote container clears the report without a request', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`GET ${IMPACT}`]: { body: impact() } });
  const w = await mountCard({ id: 'c1' });
  assert.ok(q('.lh-card'));
  await w.setProps({ container: { id: 'c1', is_remote: true } });
  assert.equal(q('.lh-card'), null);
  assert.equal(api.calls.length, 1);
});

test('unmounting during the request is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${IMPACT}`]: async () => { await g.wait(); return { body: impact() }; } });
  const w = await mountCard({ id: 'c1' });
  w.unmount();
  await g.open();
});
