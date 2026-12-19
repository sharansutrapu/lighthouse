import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import OperationDialog from '../../../src/features/inbox/OperationDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { deferred, flush, resetState, signIn } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetState();
});

const action = { label: 'Restart web', op_id: 'container.restart', params: { name: 'web', graceful: true } };
const dryRun = { run: { status: 'dry_run' }, plan: 'Will restart container web', findings: [{ severity: 'warn', message: 'It has 2 active connections' }] };
const succeeded = { run: { status: 'succeeded' }, plan: 'Restarted web', findings: [] };
const blocked = { run: { status: 'blocked' }, plan: 'Blocked by policy', findings: [{ severity: 'block', message: 'Maintenance window', overridable: true }] };

const dialog = () => document.body.querySelector('[role="dialog"]');
const button = (label) => [...document.body.querySelectorAll('button')].find((b) => b.textContent.trim() === label);
const text = () => dialog().textContent.replace(/\s+/g, ' ');

async function mountDialog(props = {}) {
  signIn();
  wrapper = mount(OperationDialog, { props: { action, ...props }, attachTo: document.body });
  await flush();
}

test('starts with a dry run, showing a checking state and a disabled Cancel until the plan arrives', async () => {
  const gate = deferred();
  api = mockApi({ 'POST /api/operations/:id/run': async () => { await gate.promise; return { body: dryRun }; } });
  await mountDialog();
  assert.match(text(), /Checking what this would do/);
  assert.equal(button('Cancel').disabled, true);
  assert.equal(button('Run now'), undefined);
  assert.match(text(), /container\.restart/);
  assert.match(text(), /name: web, graceful: true/);
  gate.release();
  await flush();
  assert.equal(button('Cancel').disabled, false);
  assert.ok(button('Run now'));
});

test('the dry run posts to the encoded operation path with params and dry_run=true, force=false', async () => {
  api = mockApi({ 'POST /api/operations/:id/run': { body: dryRun } });
  await mountDialog({ action: { ...action, op_id: 'weird/op id' } });
  const [call] = api.calls;
  assert.equal(call.method, 'POST');
  assert.equal(call.path, '/api/operations/weird%2Fop%20id/run');
  assert.deepEqual(call.json, { params: action.params, dry_run: true, force: false });
});

test('shows the plan, the findings and the dry-run explanation', async () => {
  api = mockApi({ 'POST /api/operations/:id/run': { body: dryRun } });
  await mountDialog();
  assert.match(text(), /Will restart container web/);
  assert.match(text(), /warn\s*It has 2 active connections/);
  assert.match(text(), /This was a dry run: nothing has been changed yet/);
  assert.ok(button('Run now'));
  assert.equal(button('Override and run'), undefined);
});

test('Run now sends the real request once, reports success with a toast and emits done', async () => {
  const gate = deferred();
  api = mockApi({
    'POST /api/operations/:id/run': async (req) => {
      if (req.json.dry_run) return { body: dryRun };
      await gate.promise;
      return { body: succeeded };
    },
  });
  await mountDialog();
  button('Run now').click();
  await flush(1);
  assert.equal(button('Cancel').disabled, true, 'cannot be dismissed while running');
  assert.equal(button('Run now'), undefined, 'the run button is gone, so it cannot be clicked twice');
  gate.release();
  await flush();
  assert.equal(api.calls.length, 2);
  assert.deepEqual(api.calls[1].json, { params: action.params, dry_run: false, force: false });
  assert.match(text(), /Done\. The inbox will update/);
  assert.equal(button('Close').disabled, false);
  assert.equal(wrapper.emitted('done').length, 1);
  assert.equal(sharedState.toast.title, 'Done');
  assert.equal(sharedState.toast.message, 'Restarted web');
  assert.equal(sharedState.toast.type, 'success');
});

test('Close and Escape emit close once the work is finished; Cancel before running sends nothing more', async () => {
  api = mockApi({ 'POST /api/operations/:id/run': { body: dryRun } });
  await mountDialog();
  button('Cancel').click();
  assert.equal(wrapper.emitted('close').length, 1);
  dialog().dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2);
  assert.equal(api.calls.length, 1, 'only the dry run was sent');
  assert.equal(wrapper.emitted('done'), undefined);
});

test('Escape does nothing while the dry run is still being computed', async () => {
  const gate = deferred();
  api = mockApi({ 'POST /api/operations/:id/run': async () => { await gate.promise; return { body: dryRun }; } });
  await mountDialog();
  dialog().dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined);
  gate.release();
  await flush();
  dialog().dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 1);
});

test('a blocked run offers "Override and run" only to administrators, and the override sends force=true', async () => {
  api = mockApi({ 'POST /api/operations/:id/run': (req) => ({ body: req.json.dry_run || !req.json.force ? blocked : succeeded }) });
  await mountDialog({ isAdmin: false });
  assert.match(text(), /Maintenance window/);
  assert.equal(button('Override and run'), undefined);
  assert.equal(button('Run now'), undefined);
  wrapper.unmount();

  api.calls.length = 0;
  await mountDialog({ isAdmin: true });
  assert.ok(button('Override and run'));
  button('Override and run').click();
  await flush();
  assert.deepEqual(api.calls[1].json, { params: action.params, dry_run: false, force: true });
  assert.match(text(), /Done\./);
});

test('a block that cannot be overridden never offers the override', async () => {
  api = mockApi({ 'POST /api/operations/:id/run': { body: { run: { status: 'blocked' }, findings: [{ severity: 'block', message: 'Locked', overridable: false }] } } });
  await mountDialog({ isAdmin: true });
  assert.equal(button('Override and run'), undefined);
});

test('a denied operation says the account is not allowed and offers no run button', async () => {
  api = mockApi({ 'POST /api/operations/:id/run': { status: 403, body: { run: { status: 'denied' }, findings: [], plan: '' } } });
  await mountDialog({ isAdmin: true });
  assert.match(text(), /Your account is not allowed to run this operation/);
  assert.equal(button('Run now'), undefined);
  assert.equal(button('Override and run'), undefined);
});

test('request errors (500, 401, network) are shown as the message and nothing can be run', async () => {
  for (const [reply, expected] of [
    [{ status: 500, body: { error: 'operation engine offline' } }, /operation engine offline/],
    [{ status: 401, body: { error: 'Authentication required' } }, /Authentication required/],
    [{ networkError: true }, /server is unreachable/],
  ]) {
    api = mockApi({ 'POST /api/operations/:id/run': reply });
    await mountDialog();
    assert.match(text(), expected);
    assert.equal(button('Run now'), undefined);
    assert.ok(button('Cancel'));
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('a failed real run is shown without a done event or success toast', async () => {
  sharedState.toast.title = '';
  api = mockApi({ 'POST /api/operations/:id/run': (req) => (req.json.dry_run ? { body: dryRun } : { status: 500, body: { error: 'docker daemon refused' } }) });
  await mountDialog();
  button('Run now').click();
  await flush();
  assert.match(text(), /docker daemon refused/);
  assert.equal(wrapper.emitted('done'), undefined);
  assert.equal(sharedState.toast.title, '');
  assert.equal(button('Run now'), undefined);
  assert.equal(button('Cancel').disabled, false);
});
