import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import DoctorView from '../../../src/features/onboarding/DoctorView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, flush } from '../_shared/_helpers.js';

const h = harness();
const realCreate = URL.createObjectURL;
afterEach(async () => {
  URL.createObjectURL = realCreate;
  await h.done();
});

const DOCTOR = '/api/admin/doctor';
async function mountDoctor() {
  const w = h.mount(DoctorView);
  await flush();
  return w;
}

test('a null report shows no checks and no last-run text', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${DOCTOR}`]: { text: 'null' } });
  await mountDoctor();
  assert.match(bodyText(), /No checks were returned/);
  assert.doesNotMatch(bodyText(), /Last run/);
  assert.equal(q('[role="alert"]'), null);
  assert.deepEqual(qa('.lh-grid-4 .lh-card').map((c) => c.lastElementChild.textContent.trim()), ['0', '0', '0', '0']);
});

test('a report without a timestamp still lists its checks', async () => {
  signIn(ADMIN);
  h.mockApi({ [`GET ${DOCTOR}`]: { body: { checks: [{ id: 'a', status: 'pass', category: 'runtime', title: 'Docker reachable', detail: 'ok' }] } } });
  await mountDoctor();
  assert.match(bodyText(), /Docker reachable/);
  assert.doesNotMatch(bodyText(), /Last run/);
});

test('a snapshot reply without details still reports success', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${DOCTOR}`]: { body: { checks: [] } },
    'POST /api/admin/upgrade/snapshot': { text: 'null' },
  });
  await mountDoctor();
  await click(buttonByText('Pre-Upgrade Snapshot'));
  assert.match(q('[role="status"]').textContent, /Created snapshot/);
  assert.equal(sharedState.toast.title, 'Snapshot created');
  assert.equal(q('[role="alert"]'), null);
});

test('a snapshot failure shows the server error and no success message', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${DOCTOR}`]: { body: { checks: [] } },
    'POST /api/admin/upgrade/snapshot': { status: 507, body: { error: 'No space left' } },
  });
  await mountDoctor();
  await click(buttonByText('Pre-Upgrade Snapshot'));
  assert.equal(q('[role="alert"]').textContent.trim(), 'No space left');
  assert.equal(q('[role="status"]'), null);
  assert.equal(buttonByText('Pre-Upgrade Snapshot').disabled, false);
});

test('a download that fails without a message falls back to a generic one', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${DOCTOR}`]: { body: { checks: [] } },
    'GET /api/admin/support-bundle': { text: 'zip' },
  });
  URL.createObjectURL = () => { throw new Error(''); };
  await mountDoctor();
  await click(buttonByText('Download Support Bundle'));
  assert.equal(q('[role="alert"]').textContent.trim(), 'The support bundle could not be downloaded.');
  assert.equal(buttonByText('Download Support Bundle').disabled, false);
});
