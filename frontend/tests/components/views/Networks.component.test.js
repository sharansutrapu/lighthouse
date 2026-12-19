import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import Networks from '../../../src/views/Networks.vue';
import { defineInventorySuite, mountView, signIn, resetSession, text, ADMIN } from './_helpers.js';
import { resetDom } from '../../helpers/dom.js';

const appNet = { Id: 'net-app-1', Name: 'app_default', Driver: 'bridge', Scope: 'local', IPAM: { Config: [{ Subnet: '172.20.0.0/16' }] } };
const overlay = { Id: 'net-ovl-2', Name: 'backend', Driver: 'overlay', Scope: 'swarm', IPAM: { Config: [] } };

defineInventorySuite({
  label: 'Networks',
  component: Networks,
  listPath: '/api/networks',
  wrap: (items) => ({ Items: items }),
  a: { item: appNet, rowText: /app_default.*bridge.*local.*172\.20\.0\.0\/16/, search: 'app_' },
  b: { item: overlay, rowText: /backend.*overlay.*swarm/ },
  deletePath: (n) => `/api/networks/${encodeURIComponent(n.Id)}`,
  removeLabel: (n) => `Remove network ${n.Name}`,
  emptyText: /No networks found\./,
  fetchFailText: /Failed to fetch networks\./,
  removeTitle: /Remove Network/,
  prune: {
    path: '/api/networks/prune',
    title: /Prune Unused Networks/,
    successText: /Pruned networks on 1 node/,
  },
});

test('Networks: built-in networks cannot be removed and no request is possible', async () => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  const api = mockApi({
    'GET /api/networks': {
      body: ['bridge', 'host', 'none'].map((Name) => ({ Id: `id-${Name}`, Name, Driver: Name, Scope: 'local' })).concat(appNet),
    },
    'GET /api/containers': { body: [] },
  });
  const { wrapper } = await mountView(Networks);
  for (const name of ['bridge', 'host', 'none']) {
    const button = wrapper.find(`button[aria-label="Remove network ${name}"]`);
    assert.notEqual(button.attributes('disabled'), undefined, `${name} is protected`);
    assert.match(button.attributes('title'), /cannot be removed/);
    await button.trigger('click');
  }
  assert.equal(document.body.querySelector('[role="dialog"]'), null);
  assert.equal(wrapper.find('button[aria-label="Remove network app_default"]').attributes('disabled'), undefined);
  wrapper.unmount();
  api.restore();
  resetDom();
  resetSession();
});

test('Networks: the used-by column follows container network attachments and missing subnets show a dash', async () => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  const api = mockApi({
    'GET /api/networks': { body: [appNet, overlay] },
    'GET /api/containers': {
      body: [
        { id: 'abcdefabcdefabcdef', name: '/web', networks: { Networks: { app_default: {} } } },
        { id: 'fedcbafedcbafedcba', networks: { Networks: { app_default: {} } } },
        { id: 'zzzzzzzzzzzzzzzzzz', name: '/other', networks: { Networks: { elsewhere: {} } } },
      ],
    },
  });
  const { wrapper } = await mountView(Networks);
  const rows = wrapper.findAll('tbody tr');
  assert.match(rows[0].text(), /web, fedcbafedcba/);
  assert.doesNotMatch(rows[0].text(), /other/);
  assert.doesNotMatch(rows[1].text(), /172\./);
  wrapper.unmount();
  api.restore();
  resetDom();
  resetSession();
});
