import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import Images from '../../../src/views/Images.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { defineInventorySuite, mountView, signIn, resetSession, text, ADMIN } from './_helpers.js';
import { resetDom } from '../../helpers/dom.js';

const alpha = { Id: 'sha256:aaaaaaaaaaaa1111222233334444', RepoTags: ['nginx:latest'], Size: 1536, Created: 1700000000 };
const beta = { Id: 'sha256:bbbbbbbbbbbb5555666677778888', RepoTags: null, Size: 0, Created: 0 };

defineInventorySuite({
  label: 'Images',
  component: Images,
  listPath: '/api/images',
  wrap: (items) => ({ Items: items }),
  a: { item: alpha, rowText: /aaaaaaaaaaaa.*nginx:latest.*1\.5KB/, search: 'nginx' },
  b: { item: beta, rowText: /bbbbbbbbbbbb.*0B.*Unknown/ },
  deletePath: (img) => `/api/images/${encodeURIComponent(img.Id)}`,
  removeLabel: (img) => `Remove image ${img.Id.replace('sha256:', '').substring(0, 12)}`,
  emptyText: /No images found\./,
  fetchFailText: /Failed to fetch images\./,
  removeTitle: /Remove Image/,
  prune: {
    path: '/api/images/prune',
    title: /Prune Unused Images/,
    extraBody: { all_unused: false },
    successText: /Pruned images on 1 node\. Freed 2KB/,
  },
});

let api;
let wrapper;
const dialog = () => document.body.querySelector('[role="dialog"]');
const dialogButton = (name) => [...dialog().querySelectorAll('button')].find((x) => x.textContent.trim() === name);

test('Images accepts a bare array response and lists which containers use an image', async () => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  api = mockApi({
    'GET /api/images': { body: [alpha, beta] },
    'GET /api/containers': {
      body: [
        { id: 'c1234567890abcdef', name: '/web', image: 'nginx:latest' },
        { id: 'd1234567890abcdef', name: '/db', image_id: beta.Id },
        { id: 'e1234567890abcdef', image: 'other' },
      ],
    },
  });
  ({ wrapper } = await mountView(Images));
  const rows = wrapper.findAll('tbody tr');
  assert.match(rows[0].text(), /web/);
  assert.match(rows[1].text(), /db/);
  assert.doesNotMatch(text(wrapper), /e12345678/);
  wrapper.unmount();
  api.restore();
  resetDom();
  resetSession();
});

test('Images: prune can include all unused images and stopped containers', async () => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  api = mockApi({
    'GET /api/images': { body: { Items: [alpha] } },
    'GET /api/containers': { body: [] },
    'POST /api/images/prune': { body: { Warning: 'one image was busy', SpaceReclaimed: 100 } },
  });
  ({ wrapper } = await mountView(Images));
  await wrapper.findAll('button').find((b) => b.text().includes('Prune Unused')).trigger('click');
  await flush();
  const boxes = dialog().querySelectorAll('input[type="checkbox"]');
  assert.equal(boxes.length, 2);
  for (const box of boxes) {
    box.checked = true;
    box.dispatchEvent(new Event('change', { bubbles: true }));
  }
  await flush();
  dialogButton('Confirm').click();
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/images/prune')[0].json, { remove_containers: true, all_unused: true });
  assert.equal(sharedState.toast.title, 'Pruned with warnings');
  assert.match(sharedState.toast.message, /local: one image was busy/);
  assert.equal(sharedState.toast.type, 'warning');
  wrapper.unmount();
  api.restore();
  resetDom();
  resetSession();
});
