import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import AcceptDialog from '../../../src/features/posture/AcceptDialog.vue';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, setValue, key, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const finding = { id: 'f/42', title: 'Privileged container', subject: 'web' };
const mountDialog = () => h.mount(AcceptDialog, { props: { finding } });
const submit = async () => {
  q('#pst-accept-form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const ACCEPT_PATH = '/api/posture/findings/f%2F42/accept';

test('shows what is being accepted, defaults and limits', async () => {
  signIn(ADMIN);
  mountDialog();
  await flush();
  assert.match(bodyText(), /Privileged container.*on.*web/);
  assert.match(bodyText(), /Accept for \(days, at most 90\)/);
  assert.equal(q('#pst-accept-days').value, '30');
  assert.equal(q('#pst-accept-reason').getAttribute('maxlength'), '500');
  assert.match(bodyText(), /0 \/ 500/);
  assert.match(bodyText(), /Expires on /);
  assert.equal(buttonByText('30 days').getAttribute('aria-pressed'), 'true');
  assert.equal(buttonByText('7 days').getAttribute('aria-pressed'), 'false');
  assert.equal(document.activeElement, q('#pst-accept-reason'), 'the reason field is focused first');
});

test('a blank reason is rejected locally, shows a message and sends nothing', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  mountDialog();
  await submit();
  assert.match(q('[role="alert"]').textContent, /Please give a reason\./);
  assert.equal(q('#pst-accept-reason').getAttribute('aria-invalid'), 'true');
  await setValue(q('#pst-accept-reason'), '   ');
  await submit();
  assert.match(q('[role="alert"]').textContent, /Please give a reason\./);
  assert.equal(api.calls.length, 0);
});

test('an invalid number of days is rejected; presets set it; messages disappear when valid', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  mountDialog();
  await setValue(q('#pst-accept-reason'), 'Because');
  await setValue(q('#pst-accept-days'), '0');
  await submit();
  assert.match(q('[role="alert"]').textContent, /Choose between 1 and 90 days\./);
  await setValue(q('#pst-accept-days'), '91');
  await submit();
  assert.match(q('[role="alert"]').textContent, /Choose between 1 and 90 days\./);
  await setValue(q('#pst-accept-days'), '2.5');
  await submit();
  assert.match(q('[role="alert"]').textContent, /Choose between/);
  assert.equal(api.calls.length, 0);

  await click(buttonByText('7 days'));
  assert.equal(q('#pst-accept-days').value, '7');
  assert.equal(q('[role="alert"]'), null);
  assert.equal(buttonByText('7 days').getAttribute('aria-pressed'), 'true');
});

test('a too long reason is reported (counted in characters)', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  mountDialog();
  await setValue(q('#pst-accept-reason'), 'x'.repeat(501));
  await submit();
  assert.match(q('[role="alert"]').textContent, /at most 500 characters/);
  assert.equal(api.calls.length, 0);
});

test('a valid submit posts the trimmed reason and days, then emits done with the response', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`POST ${ACCEPT_PATH}`]: { body: { id: 'f/42', status: 'accepted' } } });
  const w = mountDialog();
  await setValue(q('#pst-accept-reason'), '  Maintenance window  ');
  await click(buttonByText('90 days'));
  await submit();
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].method, 'POST');
  assert.equal(api.calls[0].path, ACCEPT_PATH);
  assert.deepEqual(api.calls[0].json, { reason: 'Maintenance window', days: 90 });
  assert.deepEqual(w.emitted('done')[0][0], { id: 'f/42', status: 'accepted' });
});

test('the footer submit button is wired to the form', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`POST ${ACCEPT_PATH}`]: { body: {} } });
  mountDialog();
  await setValue(q('#pst-accept-reason'), 'ok');
  const btn = buttonByText('Accept risk');
  assert.equal(btn.getAttribute('form'), 'pst-accept-form');
  assert.equal(btn.type, 'submit');
  await click(btn);
  assert.equal(api.calls.length, 1, 'clicking Accept risk submits the form');
});

test('server errors (400, 403, 401 and offline) are shown and the dialog stays open', async () => {
  signIn(ADMIN);
  let mode = 400;
  const api = h.mockApi({
    [`POST ${ACCEPT_PATH}`]: () =>
      mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 400 ? 'reason is too vague' : mode === 403 ? 'Administrator access required' : 'Authentication required' } },
  });
  const w = mountDialog();
  await setValue(q('#pst-accept-reason'), 'fine');
  await submit();
  assert.match(q('[role="alert"]').textContent, /reason is too vague/);
  mode = 403;
  await submit();
  assert.equal(qa('[role="alert"]').length, 1, 'the previous error is replaced, not stacked');
  assert.match(q('[role="alert"]').textContent, /Administrator access required/);
  mode = 401;
  await submit();
  assert.match(q('[role="alert"]').textContent, /Authentication required/);
  assert.equal(h.sessionLost, 1, '401 without a refresh token signs the user out');
  mode = 'net';
  await submit();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  assert.equal(w.emitted('done'), undefined);
  assert.equal(api.calls.length, 4);
  assert.equal(buttonByText('Accept risk').disabled, false, 'the form is usable again after a failure');
});

test('while saving the buttons are disabled so a second submit is impossible; Escape does not close', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({ [`POST ${ACCEPT_PATH}`]: async () => { await g.wait(); return { body: {} }; } });
  const w = mountDialog();
  await setValue(q('#pst-accept-reason'), 'fine');
  await submit();
  assert.equal(buttonByText(/Saving/).disabled, true);
  assert.equal(buttonByText('Cancel').disabled, true);
  await click(buttonByText(/Saving/));
  await key(q('[role="dialog"]'), 'Escape');
  assert.equal(w.emitted('close'), undefined);
  await g.open();
  assert.equal(api.calls.length, 1);
  assert.equal(w.emitted('done').length, 1);
});

test('Cancel and Escape emit close without any request', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  const w = mountDialog();
  await click(buttonByText('Cancel'));
  await key(q('[role="dialog"]'), 'Escape');
  assert.equal(w.emitted('close').length, 2);
  assert.equal(api.calls.length, 0);
});
