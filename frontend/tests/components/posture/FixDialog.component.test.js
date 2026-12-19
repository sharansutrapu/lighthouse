import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import FixDialog from '../../../src/features/posture/FixDialog.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, key, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const finding = {
  id: 'f1',
  title: 'Container runs privileged',
  subject: 'web',
  fix: { op_id: 'container.harden', label: 'Drop privileges', description: 'Recreates the container unprivileged.', params: { container: 'ignored-name', read_only: 'true' } },
};
const PATH = '/api/operations/container.harden/run';
const dryRun = (extra = {}) => ({ body: { run: { status: 'dry_run' }, plan: 'Recreate web without --privileged', findings: [{ severity: 'warn', message: 'Brief downtime' }], ...extra } });

const mountFix = (f = finding) => h.mount(FixDialog, { props: { finding: f } });

test('always dry-runs first and shows the plan, checks and parameters', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`POST ${PATH}`]: dryRun() });
  mountFix();
  assert.match(bodyText(), /Checking what this would change/, 'a spinner is shown while previewing');
  assert.equal(buttonByText('Apply fix').disabled, true);
  await flush();
  assert.equal(api.calls.length, 1);
  assert.deepEqual(api.calls[0].json, { params: { container: 'ignored-name', read_only: 'true' }, dry_run: true, force: false });
  const text = bodyText();
  assert.match(text, /Drop privileges/);
  assert.match(text, /Nothing has been changed yet/);
  assert.match(text, /Recreate web without --privileged/);
  assert.match(text, /Brief downtime/);
  assert.match(text, /Recreates the container unprivileged\./);
  assert.match(q('dl').textContent, /web/, 'the container param shows the finding subject');
  assert.doesNotMatch(q('dl').textContent, /ignored-name/);
  assert.equal(buttonByText('Apply fix').disabled, false);
  assert.equal(buttonByText('Override and apply'), undefined);
});

test('Apply posts dry_run=false/force=false, emits done with the result message and closes nothing else', async () => {
  signIn(ADMIN);
  let n = 0;
  const api = h.mockApi({ [`POST ${PATH}`]: () => (++n === 1 ? dryRun() : { body: { run: { status: 'succeeded' }, result: { message: 'Container recreated' } } }) });
  const w = mountFix();
  await flush();
  await click(buttonByText('Apply fix'));
  assert.deepEqual(api.calls[1].json, { params: { container: 'ignored-name', read_only: 'true' }, dry_run: false, force: false });
  assert.deepEqual(w.emitted('done')[0][0], { message: 'Container recreated' });
  assert.equal(w.emitted('close'), undefined);
});

test('a succeeded run without a message falls back to a default sentence', async () => {
  signIn(ADMIN);
  let n = 0;
  h.mockApi({ [`POST ${PATH}`]: () => (++n === 1 ? dryRun() : { body: { run: { status: 'succeeded' } } }) });
  const w = mountFix();
  await flush();
  await click(buttonByText('Apply fix'));
  assert.deepEqual(w.emitted('done')[0][0], { message: 'The fix was applied.' });
});

test('a blocked dry run cannot be applied; only an overridable block offers Override', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    [`POST ${PATH}`]: (req) => ({
      body: { run: { status: req.json.force ? 'succeeded' : 'blocked' }, findings: [{ severity: 'block', message: 'Policy says no', overridable: true }], result: { message: 'forced through' } },
    }),
  });
  const w = mountFix();
  await flush();
  assert.match(bodyText(), /This change is blocked/);
  assert.match(bodyText(), /Policy says no/);
  assert.equal(buttonByText('Apply fix').disabled, true);
  await click(buttonByText('Override and apply'));
  assert.deepEqual(api.calls[1].json.force, true);
  assert.equal(api.calls[1].json.dry_run, false);
  assert.deepEqual(w.emitted('done')[0][0], { message: 'forced through' });
});

test('a non-overridable block shows no override button', async () => {
  signIn(ADMIN);
  h.mockApi({ [`POST ${PATH}`]: { body: { run: { status: 'blocked' }, findings: [{ severity: 'block', message: 'Hard stop' }] } } });
  mountFix();
  await flush();
  assert.equal(buttonByText('Override and apply'), undefined);
  assert.equal(buttonByText('Apply fix').disabled, true);
});

test('denied, 4xx and offline preview failures are reported as errors and cannot be applied', async () => {
  signIn(ADMIN);
  h.mockApi({ [`POST ${PATH}`]: { status: 403, body: { run: { status: 'denied', message: 'No permission' } } } });
  mountFix();
  await flush();
  assert.match(q('[role="alert"]').textContent, /Not permitted/);
  assert.match(q('[role="alert"]').textContent, /No permission/);
  assert.equal(buttonByText('Apply fix').disabled, true);
  await h.done();

  signIn(ADMIN);
  h.mockApi({ [`POST ${PATH}`]: { status: 400, body: { error: 'unknown operation' } } });
  mountFix();
  await flush();
  assert.match(q('[role="alert"]').textContent, /The change could not be made/);
  assert.match(q('[role="alert"]').textContent, /unknown operation/);
  await h.done();

  signIn(ADMIN);
  h.mockApi({ [`POST ${PATH}`]: { networkError: true } });
  mountFix();
  await flush();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
});

test('an apply that fails after a good preview shows the failure', async () => {
  signIn(ADMIN);
  let n = 0;
  h.mockApi({ [`POST ${PATH}`]: () => (++n === 1 ? dryRun() : { body: { run: { status: 'failed', message: 'daemon said no' } } }) });
  const w = mountFix();
  await flush();
  await click(buttonByText('Apply fix'));
  assert.match(q('[role="alert"]').textContent, /The change could not be made/);
  assert.match(q('[role="alert"]').textContent, /daemon said no/);
  assert.equal(w.emitted('done'), undefined);
  assert.equal(buttonByText('Apply fix').disabled, true);
});

test('while applying the dialog is locked: no second apply, cancel disabled, Escape ignored', async () => {
  signIn(ADMIN);
  const g = gate();
  let n = 0;
  const api = h.mockApi({
    [`POST ${PATH}`]: async () => {
      if (++n === 1) return dryRun();
      await g.wait();
      return { body: { run: { status: 'succeeded' } } };
    },
  });
  const w = mountFix();
  await flush();
  await click(buttonByText('Apply fix'));
  assert.equal(buttonByText(/Applying/).disabled, true);
  assert.equal(buttonByText('Cancel').disabled, true);
  await click(buttonByText(/Applying/));
  await key(q('[role="dialog"]'), 'Escape');
  assert.equal(w.emitted('close'), undefined);
  await g.open();
  assert.equal(api.calls.length, 2);
  assert.equal(w.emitted('done').length, 1);
});

test('Cancel and Escape close without applying anything', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`POST ${PATH}`]: dryRun() });
  const w = mountFix();
  await flush();
  assert.equal(document.activeElement, buttonByText('Cancel'), 'Cancel is the focused default');
  await click(buttonByText('Cancel'));
  await key(q('[role="dialog"]'), 'Escape');
  assert.equal(w.emitted('close').length, 2);
  assert.equal(api.calls.length, 1, 'only the dry run was ever sent');
});

test('uses a generic title when the fix has no label and encodes the operation id', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ 'POST /api/operations/*': dryRun() });
  mountFix({ id: 'f2', title: 'T', subject: 's', fix: { op_id: 'a/b', params: {} } });
  await flush();
  assert.equal(q('h2').textContent, 'Apply fix');
  assert.equal(api.calls[0].path, '/api/operations/a%2Fb/run');
  assert.equal(qa('dl').length, 0);
});
