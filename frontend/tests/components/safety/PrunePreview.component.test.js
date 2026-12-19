import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import PrunePreview from '../../../src/features/safety/PrunePreview.vue';
import { harness, bodyText, q, qa, setChecked } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const preview = (extra = {}) => ({
  total_count: 3,
  total_bytes: 3 * 1024 * 1024,
  expires_at: 'not-a-date',
  containers: {
    count: 2,
    size_bytes: 2048,
    exact: true,
    items: [
      { id: 'c1', name: 'old-web', size_bytes: 1024, age_seconds: 7200, project: 'shop', owner: 'alice' },
      { id: 'c2', name: 'keepme', protected: true, protected_reasons: ['in_use', 'keep_label'] },
    ],
  },
  images: { count: 1, size_bytes: 0, exact: false, truncated: true, items: [] },
  ...extra,
});

test('renders totals, categories, candidates and protected items', () => {
  h.mount(PrunePreview, { props: { preview: preview() } });
  const text = bodyText();
  assert.match(text, /3 items/);
  assert.match(text, /3 MB/);
  assert.match(text, /Stopped containers/);
  assert.match(text, /Unused images/);
  assert.match(text, /old-web/);
  assert.match(text, /2 h/);
  assert.match(text, /shop · alice/);
  assert.match(text, /Deleted exactly as listed/);
  assert.match(text, /Docker removes these itself/);
  assert.match(text, /Only the largest are listed; all 1 are included/);
  assert.match(text, /Nothing to delete here/, 'a category with no candidates says so');
  assert.match(text, /1 kept/);
  assert.match(text, /keepme — in use, labelled lighthouse.keep=true/);
  assert.match(text, /valid until a few minutes from now/, 'unparseable expiry falls back to generic text');
});

test('volumes demand an acknowledgement that is emitted both ways', async () => {
  const w = h.mount(PrunePreview, { props: { preview: preview({ volumes: { count: 1, size_bytes: 5, items: [{ id: 'v', name: 'dbdata' }] } }), acknowledged: false } });
  assert.ok(q('[role="alert"]'));
  const box = q('input[type="checkbox"]');
  assert.equal(box.checked, false);
  await setChecked(box, true);
  await setChecked(box, false);
  assert.deepEqual(w.emitted('update:acknowledged').map((e) => e[0]), [true, false]);
  await w.setProps({ acknowledged: true });
  assert.equal(q('input[type="checkbox"]').checked, true);
});

test('no volumes means no acknowledgement checkbox; notes are shown', () => {
  h.mount(PrunePreview, { props: { preview: preview({ notes: ['Dangling only.', 'Other note.'] }) } });
  assert.equal(qa('input[type="checkbox"]').length, 0);
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /Dangling only\. Other note\./);
});

test('a valid expiry timestamp is rendered as a clock time', () => {
  h.mount(PrunePreview, { props: { preview: preview({ expires_at: '2030-01-01T10:00:00Z' }) } });
  assert.doesNotMatch(bodyText(), /a few minutes from now/);
  assert.match(bodyText(), /valid until/);
});
