import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import DoctorView from '../../../src/features/onboarding/DoctorView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, gate, flush } from '../_shared/_helpers.js';

const h = harness();
const realCreate = URL.createObjectURL;
const realRevoke = URL.revokeObjectURL;
const realAnchorClick = window.HTMLAnchorElement.prototype.click;
const downloads = [];
afterEach(async () => {
  URL.createObjectURL = realCreate;
  URL.revokeObjectURL = realRevoke;
  window.HTMLAnchorElement.prototype.click = realAnchorClick;
  downloads.length = 0;
  await h.done();
});
function stubDownloads() {
  URL.createObjectURL = () => 'blob:fake';
  URL.revokeObjectURL = () => {};
  window.HTMLAnchorElement.prototype.click = function click() { downloads.push({ href: this.href, name: this.download }); };
}

const DOCTOR = '/api/admin/doctor';
const check = (id, status, over = {}) => ({ id, status, category: 'runtime', title: `Check ${id}`, detail: `detail ${id}`, ...over });
const doctorBody = () => ({
  checked_at: new Date().toISOString(),
  checks: [check('a', 'pass'), check('b', 'fail', { fix_hint: 'Restart the daemon' }), check('c', 'warn'), check('d', 'info'), check('e', 'fail', { category: 'storage' })],
});
async function mountDoctor() {
  const w = h.mount(DoctorView);
  await flush();
  return w;
}

test('loads the report and shows counts, last-run time and checks sorted worst first with fix hints', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`GET ${DOCTOR}`]: { body: doctorBody() } });
  await mountDoctor();
  assert.equal(api.calls.length, 1);
  assert.deepEqual(qa('.lh-grid-4 .lh-card').map((c) => c.lastElementChild.textContent.trim()), ['1', '1', '2', '5']);
  assert.match(bodyText(), /Last run just now\./);
  const titles = qa('.lh-row strong').map((e) => e.textContent);
  assert.deepEqual(titles, ['Check b', 'Check e', 'Check c', 'Check d', 'Check a']);
  assert.ok(qa('.lh-row')[0].querySelector('.lh-badge-danger'));
  assert.ok(qa('.lh-row')[2].querySelector('.lh-badge-warn'));
  assert.ok(qa('.lh-row')[4].querySelector('.lh-badge-ok'));
  assert.match(qa('.lh-row')[0].textContent, /Fix: Restart the daemon/);
  assert.doesNotMatch(qa('.lh-row')[4].textContent, /Fix:/);
});

test('loading status, empty report', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${DOCTOR}`]: async () => { await g.wait(); return { body: { checks: [] } }; } });
  h.mount(DoctorView);
  await flush();
  assert.match(q('[role="status"]').textContent, /Running checks/);
  assert.equal(buttonByText('Running...').disabled, true);
  await g.open();
  assert.match(bodyText(), /No checks were returned\./);
});

test('errors (403, 500, offline) are shown and Re-run recovers', async () => {
  signIn(ADMIN);
  let mode = 403;
  h.mockApi({ [`GET ${DOCTOR}`]: () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: doctorBody() } : { status: mode, body: { error: mode === 403 ? 'Administrator access required' : 'doctor crashed' } }) });
  await mountDoctor();
  assert.match(q('[role="alert"]').textContent, /Administrator access required/);
  assert.doesNotMatch(bodyText(), /No checks were returned/);
  mode = 500;
  await click(buttonByText('Re-run Checks'));
  assert.match(q('[role="alert"]').textContent, /doctor crashed/);
  mode = 'net';
  await click(buttonByText('Re-run Checks'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Re-run Checks'));
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('.lh-row').length, 5);
});

test('snapshot: POSTs once, shows the filename and size, toasts, and the button is disabled meanwhile', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({
    [`GET ${DOCTOR}`]: { body: doctorBody() },
    'POST /api/admin/upgrade/snapshot': async () => { await g.wait(); return { status: 201, body: { filename: 'pre-upgrade-1.tar.gz', size_bytes: 2048 } }; },
  });
  await mountDoctor();
  await click(buttonByText('Pre-Upgrade Snapshot'));
  assert.equal(buttonByText('Snapshotting...').disabled, true);
  await click(buttonByText('Snapshotting...'));
  await g.open();
  assert.equal(api.callsTo('POST', '/api/admin/upgrade/snapshot').length, 1);
  assert.match(q('[role="status"]').textContent, /Created snapshot pre-upgrade-1\.tar\.gz \(2KB\)/);
  assert.equal(sharedState.toast.title, 'Snapshot created');
});

test('snapshot failure is shown as an error and clears the previous success message', async () => {
  signIn(ADMIN);
  let res = { body: { filename: 'x.tar.gz', size_bytes: 1 } };
  h.mockApi({ [`GET ${DOCTOR}`]: { body: doctorBody() }, 'POST /api/admin/upgrade/snapshot': () => res });
  await mountDoctor();
  await click(buttonByText('Pre-Upgrade Snapshot'));
  assert.ok(q('[role="status"]'));
  res = { status: 507, body: { error: 'No space left on device' } };
  await click(buttonByText('Pre-Upgrade Snapshot'));
  assert.match(q('[role="alert"]').textContent, /No space left on device/);
  assert.equal(q('[role="status"]'), null);
  res = { networkError: true };
  await click(buttonByText('Pre-Upgrade Snapshot'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  assert.equal(buttonByText('Pre-Upgrade Snapshot').disabled, false);
});

test('support bundle: authenticated download as a zip; failures show the server message', async () => {
  signIn(ADMIN);
  stubDownloads();
  let fail = false;
  const api = h.mockApi({
    [`GET ${DOCTOR}`]: { body: doctorBody() },
    'GET /api/admin/support-bundle': () => (fail ? { status: 403, body: { error: 'Bundle requires admin' } } : { text: 'PK' }),
  });
  await mountDoctor();
  await click(buttonByText('Download Support Bundle'));
  const [call] = api.callsTo('GET', '/api/admin/support-bundle');
  assert.match(call.headers.authorization, /^Bearer /);
  assert.deepEqual(downloads, [{ href: 'blob:fake', name: 'lighthouse-support-bundle.zip' }]);
  assert.equal(q('[role="alert"]'), null);
  fail = true;
  await click(buttonByText('Download Support Bundle'));
  assert.match(q('[role="alert"]').textContent, /Bundle requires admin/);
  assert.equal(downloads.length, 1);
  assert.equal(buttonByText('Download Support Bundle').disabled, false);
});

test('support bundle button is single-flight', async () => {
  signIn(ADMIN);
  stubDownloads();
  const g = gate();
  const api = h.mockApi({ [`GET ${DOCTOR}`]: { body: doctorBody() }, 'GET /api/admin/support-bundle': async () => { await g.wait(); return { text: 'PK' }; } });
  await mountDoctor();
  await click(buttonByText('Download Support Bundle'));
  assert.equal(buttonByText('Preparing...').disabled, true);
  await click(buttonByText('Preparing...'));
  await g.open();
  assert.equal(api.callsTo('GET', '/api/admin/support-bundle').length, 1);
  assert.equal(downloads.length, 1);
});

test('unmounting during the first run is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${DOCTOR}`]: async () => { await g.wait(); return { body: doctorBody() }; } });
  const w = h.mount(DoctorView);
  await flush();
  w.unmount();
  await g.open();
});
