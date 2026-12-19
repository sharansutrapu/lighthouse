import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import Volumes from '../../../src/views/Volumes.vue';
import Networks from '../../../src/views/Networks.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  resetSession, signIn, mountView, text, gate, ADMIN,
} from './_helpers.js';
import { holdNextJson } from './_helpers2.js';

const kinds = [
  {
    label: 'Volumes',
    component: Volumes,
    listPath: '/api/volumes',
    prunePath: '/api/volumes/prune',
    wraps: [(items) => ({ Volumes: items }), (items) => ({ Items: items }), (items) => items],
    item: (name, extra = {}) => ({ Name: name, Driver: 'local', Mountpoint: `/v/${name}`, ...extra }),
    usedBy: (name) => ({ mounts: [{ Type: 'volume', Name: name }] }),
    pruneTitle: /Prune Unused Volumes/,
    removeLabel: (n) => `Remove volume ${n}`,
    deleteRoute: 'DELETE /api/volumes/:name',
  },
  {
    label: 'Networks',
    component: Networks,
    listPath: '/api/networks',
    prunePath: '/api/networks/prune',
    wraps: [(items) => ({ Items: items }), (items) => items],
    item: (name, extra = {}) => ({ Id: `id-${name}`, Name: name, Driver: 'bridge', Scope: 'local', ...extra }),
    usedBy: (name) => ({ networks: { Networks: { [name]: { IPAddress: '1.2.3.4' } } } }),
    pruneTitle: /Prune Unused Networks/,
    removeLabel: (n) => `Remove network ${n}`,
    deleteRoute: 'DELETE /api/networks/:id',
  },
];

let api;
let wrapper;
let router;
const restores = [];
beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  while (restores.length) restores.pop()();
  sharedState.deploymentMode = 'standalone';
  sharedState.localNodeId = '';
  resetDom();
  resetSession();
});

const dialog = () => document.body.querySelector('[role="dialog"]');
const dialogButton = (name) => [...dialog().querySelectorAll('button')].find((x) => x.textContent.trim() === name);
const toast = () => ({ ...sharedState.toast });

for (const kind of kinds) {
  const { label } = kind;
  const a = kind.item('alpha');
  const b = kind.item('beta');

  async function open(routes = {}, { path = '/', settle } = {}) {
    api = mockApi({ [`GET ${kind.listPath}`]: { body: kind.wraps[0]([a, b]) }, 'GET /api/containers': { body: [] }, ...routes });
    ({ wrapper, router } = await mountView(kind.component, { path, settle }));
  }
  const rows = () => wrapper.findAll('tbody tr');
  const pruneButton = () => wrapper.findAll('button').find((x) => x.text().includes('Prune Unused'));

  test(`${label}: every list shape is understood and an unknown shape is empty`, async () => {
    for (const wrap of kind.wraps) {
      await open({ [`GET ${kind.listPath}`]: { body: wrap([a, b]) } });
      assert.equal(rows().length, 2);
      wrapper.unmount();
      api.restore();
    }
    await open({ [`GET ${kind.listPath}`]: { body: { surprise: true } } });
    assert.match(text(wrapper), /0 Total/);
    wrapper = wrapper;
  });

  test(`${label}: entries without a driver are listed and matched by name only`, async () => {
    await open({ [`GET ${kind.listPath}`]: { body: kind.wraps[0]([kind.item('named', { Driver: undefined }), kind.item('other', { Driver: 'bridge' })]) } });
    assert.equal(rows().length, 2);
    const input = wrapper.find('input[type="text"]');
    await input.setValue('named');
    assert.equal(rows().length, 1);
    await input.setValue('bridge');
    assert.equal(rows().length, 1, 'the driver is searchable when present');
    await input.setValue('zzz');
    assert.match(rows()[0].text(), /found/);
  });
  test(`${label}: hub mode only lists containers from the same node as used-by`, async () => {
    sharedState.deploymentMode = 'hub';
    sharedState.localNodeId = 'hub-1';
    await open({
      [`GET ${kind.listPath}`]: { body: kind.wraps[0]([kind.item('shared', { node_id: 'edge-a' })]) },
      'GET /api/containers': {
        body: [
          { id: 'aaaaaaaaaaaa1', name: '/same-node', node_id: 'edge-a', ...kind.usedBy('shared') },
          { id: 'bbbbbbbbbbbb2', name: '/other-node', node_id: 'edge-b', ...kind.usedBy('shared') },
          { id: 'cccccccccccc3', ...kind.usedBy('shared') },
        ],
      },
    });
    const cell = rows()[0].text();
    assert.match(cell, /same-node/);
    assert.doesNotMatch(cell, /other-node/);
    assert.doesNotMatch(cell, /cccccccccccc/, 'a container on the hub itself is not on edge-a');
  });

  test(`${label}: navigating to a ?node= link selects that node, and clearing it shows all`, async () => {
    sharedState.deploymentMode = 'hub';
    sharedState.localNodeId = 'hub-1';
    await open({ [`GET ${kind.listPath}`]: { body: kind.wraps[0]([kind.item('one', { node_id: 'edge-a' }), kind.item('two', { node_id: 'edge-b' })]) } });
    assert.equal(rows().length, 2);
    await router.push({ path: '/', query: { node: 'edge-b' } });
    await flush();
    assert.equal(wrapper.find('select').element.value, 'edge-b');
    assert.equal(rows().length, 1);
    await router.push({ path: '/' });
    await flush();
    assert.equal(wrapper.find('select').element.value, 'all');
    assert.equal(rows().length, 2);
  });

  test(`${label}: pruning with a node selected targets only that node`, async () => {
    sharedState.deploymentMode = 'hub';
    sharedState.localNodeId = 'hub-1';
    await open(
      {
        [`GET ${kind.listPath}`]: { body: kind.wraps[0]([kind.item('one', { node_id: 'edge-a' }), kind.item('two', { node_id: 'edge-b' })]) },
        [`POST ${kind.prunePath}`]: { body: {} },
      },
      { path: '/?node=edge-b' },
    );
    await pruneButton().trigger('click');
    await flush();
    assert.match(dialog().textContent, /on edge-b\?/);
    dialogButton('Confirm').click();
    await flush();
    const posts = api.callsTo('POST', kind.prunePath);
    assert.deepEqual(posts.map((p) => p.query.node_id), ['edge-b']);
    assert.equal(toast().type, 'success');
    assert.match(toast().message, /1 node\b/);
  });

  test(`${label}: hub prune with only warnings reports them as a warning across all nodes`, async () => {
    sharedState.deploymentMode = 'hub';
    sharedState.localNodeId = 'hub-1';
    await open({
      [`GET ${kind.listPath}`]: { body: kind.wraps[0]([kind.item('one', { node_id: 'edge-a' })]) },
      [`POST ${kind.prunePath}`]: (req) => ({ body: req.query.node_id === 'edge-a' ? { Warning: 'slow disk' } : {} }),
    });
    await pruneButton().trigger('click');
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().title, 'Pruned with warnings');
    assert.match(toast().message, /2 nodes/);
    assert.match(toast().message, /edge-a: slow disk/);
    assert.equal(toast().type, 'warning');
  });

  test(`${label}: a standalone prune warning is attributed to the local node`, async () => {
    await open({ [`POST ${kind.prunePath}`]: { body: { Warning: 'daemon busy' } } });
    await pruneButton().trigger('click');
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().title, 'Pruned with warnings');
    assert.match(toast().message, /local: daemon busy/);
  });

  test(`${label}: a prune failure without a JSON body gets a generic reason`, async () => {
    await open({ [`POST ${kind.prunePath}`]: { status: 502, text: 'bad gateway' } });
    await pruneButton().trigger('click');
    await flush();
    dialogButton('Confirm').click();
    await flush();
    assert.equal(toast().title, 'Prune incomplete');
    assert.match(toast().message, /local: prune failed/);
  });

  test(`${label}: a list failure or body that lands after unmount is ignored`, async () => {
    const g = gate();
    api = mockApi({ [`GET ${kind.listPath}`]: () => g.hold({ networkError: true }), 'GET /api/containers': { body: [] } });
    ({ wrapper } = await mountView(kind.component, { settle: 1 }));
    wrapper.unmount();
    wrapper = null;
    g.release();
    await flush();
    assert.equal(toast().visible, false);

    api.restore();
    const held = holdNextJson();
    restores.push(held.restore);
    api = mockApi({ [`GET ${kind.listPath}`]: { body: kind.wraps[0]([a]) }, 'GET /api/containers': { body: [] } });
    ({ wrapper } = await mountView(kind.component, { settle: 2 }));
    wrapper.unmount();
    wrapper = null;
    held.release();
    await flush();
    assert.equal(toast().visible, false);
  });

  test(`${label}: a list superseded by a newer reload is dropped, including its failure`, async () => {
    const stale = gate();
    let calls = 0;
    api = mockApi({
      [`GET ${kind.listPath}`]: () => {
        calls += 1;
        if (calls === 1) return { body: kind.wraps[0]([a, b]) };
        if (calls === 2) return stale.hold({ networkError: true });
        return { body: kind.wraps[0]([b]) };
      },
      'GET /api/containers': { body: [] },
      [kind.deleteRoute]: { body: {} },
    });
    ({ wrapper } = await mountView(kind.component));
    for (const name of ['alpha', 'beta']) {
      wrapper.get(`button[aria-label="${kind.removeLabel(name)}"]`).element.click();
      await flush();
      dialogButton('Confirm').click();
      await flush();
    }
    assert.equal(calls, 3);
    stale.release();
    await flush();
    assert.equal(toast().type === 'error' && /Failed to fetch/.test(toast().message), false, 'the stale failure is not reported');
    assert.equal(rows().length, 1);
    assert.doesNotMatch(text(wrapper), /could not be reached/);
  });
}