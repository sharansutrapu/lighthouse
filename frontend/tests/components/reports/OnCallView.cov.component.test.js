import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import OnCallView from '../../../src/features/reports/OnCallView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { harness, signIn, ADMIN, bodyText, q, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

test('a null rotation list shows the empty state, not an error', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/oncall/rotations': { text: 'null' } });
  h.mount(ConfirmDialog);
  h.mount(OnCallView);
  await flush(6);
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /No on-call rotations/);
});

