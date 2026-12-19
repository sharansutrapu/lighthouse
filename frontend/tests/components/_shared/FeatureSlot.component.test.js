import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, VIEWER, EDITOR, bodyText, q, qa, flush, waitFor, registerRegistryShim } from './_helpers.js';

registerRegistryShim();
const { default: FeatureSlot } = await import('../../../src/features/FeatureSlot.vue');
// Slot components are lazy (defineAsyncComponent); load them up front so "not rendered" assertions are meaningful.
await Promise.all([
  import('../../../src/features/safety/StackCheck.vue'),
  import('../../../src/features/safety/StackHistory.vue'),
  import('../../../src/features/posture/PostureCard.vue'),
]);

const h = harness();
afterEach(() => h.done());

const settle = () => flush(10);
const mountSlot = async (props) => {
  const res = await h.mountWithRouter(FeatureSlot, { props });
  await settle();
  return res;
};

const stack = { id: 7, name: 'shop', status: 'running', compose_content: 'services: {}', env_content: '' };

test('stack-detail renders the safety and catalog panels with the stack the page hands over', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    'POST /api/preflight/stack': { body: { ok: true, counts: {}, findings: [] } },
    'GET /api/stacks/7/revisions': { body: { revisions: [] } },
  });
  await mountSlot({ name: 'stack-detail', context: { stack } });
  await waitFor(() => /Check before deploying/.test(bodyText()) && /History/.test(bodyText()), { label: 'async slot components load' });
  await settle();
  const text = bodyText();
  assert.match(text, /Check before deploying/);
  assert.match(text, /History/);
  assert.match(text, /Catalog & Stack Actions/);
  assert.equal(api.callsTo('GET', '/api/stacks/7/revisions').length, 1, 'StackHistory loaded the revisions of the stack from context.stack');
});

test('the panels really receive `stack`: Check sends its id and the editor text; catalog actions target its id', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    'POST /api/preflight/stack': { body: { ok: true, counts: {}, findings: [] } },
    'GET /api/stacks/7/revisions': { body: { revisions: [] } },
    'POST /api/stacks/7/clone': { body: { name: 'shop-copy' } },
  });
  await mountSlot({ name: 'stack-detail', context: { stack } });
  const click = async (re) => {
    qa('button').find((b) => re.test(b.textContent)).click();
    await settle();
  };
  await click(/Check this stack/);
  assert.deepEqual(api.callsTo('POST', '/api/preflight/stack')[0].json, { stack_id: 7, compose_content: 'services: {}', env_content: '' });
  await click(/Clone Stack/);
  q('.lh-card form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await settle();
  assert.equal(api.callsTo('POST', '/api/stacks/7/clone').length, 1);
});

test('a user without stack permissions only gets the catalog actions (the server enforces the rest)', async () => {
  signIn(VIEWER);
  h.mockApi({});
  await mountSlot({ name: 'stack-detail', context: { stack } });
  assert.doesNotMatch(bodyText(), /Check before deploying/);
  assert.doesNotMatch(bodyText(), /\bHistory\b/);
  assert.match(bodyText(), /Catalog & Stack Actions/);
});

test('an editor gets the check and the history', async () => {
  signIn(EDITOR);
  h.mockApi({ 'GET /api/stacks/7/revisions': { body: { revisions: [] } } });
  await mountSlot({ name: 'stack-detail', context: { stack } });
  assert.match(bodyText(), /Check before deploying/);
  assert.match(bodyText(), /No revisions yet/);
});

test('container-detail passes `container` to the posture and blast-radius cards', async () => {
  signIn(VIEWER);
  const api = h.mockApi({
    'GET /api/posture/findings': { body: { findings: [] } },
    'GET /api/topology/impact': { body: { severity: 'medium', shared_networks: ['net1'], affected_peers: [], dependent_peers: [], shared_volumes: [] } },
  });
  await mountSlot({ name: 'container-detail', context: { container: { id: 'abc123', name: '/web' } } });
  await waitFor(() => api.callsTo('GET', '/api/posture/findings').length && api.callsTo('GET', '/api/topology/impact').length, { label: 'posture and impact requested' });
  await settle();
  assert.equal(api.callsTo('GET', '/api/posture/findings')[0].query.subject, 'web');
  assert.equal(api.callsTo('GET', '/api/topology/impact')[0].query.id, 'abc123');
  assert.match(bodyText(), /No open findings for this container\./);
  assert.match(bodyText(), /Shared networks: net1/);
});

test('container-detail context for a remote container: no posture/impact requests', async () => {
  signIn(VIEWER);
  const api = h.mockApi({});
  await mountSlot({ name: 'container-detail', context: { container: { id: 'r1', name: 'cache', is_remote: true } } });
  await waitFor(() => /Containers on remote nodes are not evaluated/.test(bodyText()), { label: 'posture card loaded' });
  assert.equal(api.callsTo('GET', '/api/posture/findings').length, 0);
  assert.equal(api.callsTo('GET', '/api/topology/impact').length, 0);
  assert.match(bodyText(), /Containers on remote nodes are not evaluated/);
});

test('operation-result and stack-run-error render the explanation passed in context', async () => {
  signIn(VIEWER);
  h.mockApi({});
  const explanation = { code: 'port', title: 'Port already allocated', cause: 'Another container uses it', fix: 'Choose another port', severity: 'block' };
  await mountSlot({ name: 'operation-result', context: { explanation } });
  assert.match(bodyText(), /Port already allocated/);
  await h.done();
  signIn(VIEWER);
  h.mockApi({});
  await mountSlot({ name: 'stack-run-error', context: { explanation } });
  assert.match(bodyText(), /How to fix it: Choose another port/);
  await h.done();
  signIn(VIEWER);
  h.mockApi({});
  await mountSlot({ name: 'stack-run-error', context: { explanation: null } });
  assert.equal(q('aside'), null);
});

test('dashboard-top: the demo banner for everyone, the setup card for admins only', async () => {
  signIn(ADMIN);
  h.mockApi({
    'GET /api/config': { body: { demo_mode: true } },
    'GET /api/setup/status': { body: { completed: 2, total: 6, dismissed: false } },
  });
  await mountSlot({ name: 'dashboard-top' });
  assert.match(bodyText(), /Demo Mode/);
  assert.match(bodyText(), /Setup Progress: 2 \/ 6 steps complete/);
  await h.done();

  signIn(VIEWER);
  const api = h.mockApi({
    'GET /api/config': { body: { demo_mode: true } },
    'GET /api/setup/status': { body: { completed: 2, total: 6, dismissed: false } },
  });
  await mountSlot({ name: 'dashboard-top' });
  assert.match(bodyText(), /Demo Mode/);
  assert.doesNotMatch(bodyText(), /Setup Progress/);
  assert.equal(api.callsTo('GET', '/api/setup/status').length, 0, 'the hidden card never even fetches');
});

test('a slot nobody registered renders nothing, and visibility follows the live current user', async () => {
  signIn(VIEWER);
  h.mockApi({ 'GET /api/config': { body: { demo_mode: false } }, 'GET /api/setup/status': { body: { completed: 1, total: 3 } } });
  const { wrapper } = await mountSlot({ name: 'no-such-slot' });
  assert.equal(wrapper.html().replace(/<!--.*?-->/g, '').trim(), '');
  await wrapper.setProps({ name: 'dashboard-top' });
  await settle();
  assert.doesNotMatch(bodyText(), /Setup Progress/);
  sharedState.currentUser = { ...ADMIN };
  await settle();
  assert.match(bodyText(), /Setup Progress: 1 \/ 3 steps complete/);
});
