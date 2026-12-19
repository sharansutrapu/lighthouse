import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import Volumes from '../../../src/views/Volumes.vue';
import { defineInventorySuite, mountView, signIn, resetSession, text, ADMIN } from './_helpers.js';
import { resetDom } from '../../helpers/dom.js';

const data = { Name: 'pgdata', Driver: 'local', Mountpoint: '/var/lib/docker/volumes/pgdata/_data' };
const cache = { Name: 'x'.repeat(40), Driver: 'nfs', Mountpoint: '/mnt/cache' };

defineInventorySuite({
  label: 'Volumes',
  component: Volumes,
  listPath: '/api/volumes',
  wrap: (items) => ({ Volumes: items }),
  a: { item: data, rowText: /pgdata.*local.*\/var\/lib\/docker\/volumes\/pgdata/, search: 'pgdata' },
  b: { item: cache, rowText: /x{30}\.\.\..*nfs/ },
  deletePath: (v) => `/api/volumes/${encodeURIComponent(v.Name)}`,
  removeLabel: (v) => `Remove volume ${v.Name}`,
  emptyText: /No volumes found\./,
  fetchFailText: /Failed to fetch volumes\./,
  removeTitle: /Remove Volume/,
  prune: {
    path: '/api/volumes/prune',
    title: /Prune Unused Volumes/,
    successText: /Pruned volumes on 1 node\. Freed 2KB/,
  },
});

test('Volumes: the used-by column follows container mounts and the list accepts Items/array shapes', async () => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  const api = mockApi({
    'GET /api/volumes': { body: [data, cache] },
    'GET /api/containers': {
      body: [
        { id: 'abcdefabcdefabcdef', name: '/db', mounts: [{ Type: 'volume', Name: 'pgdata' }, { Type: 'bind', Name: 'pgdata' }] },
        { id: 'fedcbafedcbafedcba', mounts: [{ type: 'volume', name: 'pgdata' }] },
        { id: 'noiseid0000000000', name: '/noise', mounts: [{ Type: 'bind', Name: 'pgdata' }] },
      ],
    },
  });
  const { wrapper } = await mountView(Volumes);
  const first = wrapper.findAll('tbody tr')[0].text();
  assert.match(first, /db, fedcbafedcba/);
  assert.doesNotMatch(first, /noise/);
  assert.match(text(wrapper), /2 Total/);
  wrapper.unmount();
  api.restore();
  resetDom();
  resetSession();
});

test('Volumes: long names are truncated but keep the full name as a tooltip', async () => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  const api = mockApi({ 'GET /api/volumes': { body: { Volumes: [cache] } }, 'GET /api/containers': { body: [] } });
  const { wrapper } = await mountView(Volumes);
  const label = wrapper.find('tbody strong');
  assert.equal(label.attributes('title'), cache.Name);
  assert.equal(label.text(), `${'x'.repeat(30)}...`);
  wrapper.unmount();
  api.restore();
  resetDom();
  resetSession();
});
