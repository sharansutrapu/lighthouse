import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import MfaCard from '../../../src/features/identity/MfaCard.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { deferred, $, $$, buttonByText, flush, installClipboard, removeClipboard, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;
const restores = [];

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  while (restores.length) restores.pop()();
  removeClipboard();
  resetState();
});

async function mountCard(props = {}) {
  signIn();
  wrapper = mount(MfaCard, { props: { account: 'alice', ...props }, attachTo: document.body });
  await flush();
  return wrapper;
}

const off = { supported: true, enabled: false, required: false, enrolment_required: false };
const on = { supported: true, enabled: true, required: false, enabled_at: '2024-03-01T10:00:00Z', recovery_codes_remaining: 8 };
const setupReply = { secret: 'JBSWY3DPEHPK3PXP', account: 'alice', otpauth_uri: 'otpauth://totp/LightHouse:alice?secret=JBSWY3DPEHPK3PXP' };
const alertText = () => $(wrapper, '[role="alert"]')?.textContent.trim();

test('renders the On/Off badge and an enrol button when MFA is off', async () => {
  await mountCard({ status: off });
  assert.equal($(wrapper, '.badge').textContent.trim(), 'Off');
  assert.ok(buttonByText(wrapper, 'Set up two-factor authentication'));
});

test('shows loading and error states instead of the controls', async () => {
  await mountCard({ status: null, loading: true });
  assert.match(wrapper.text(), /Loading/);
  assert.equal($(wrapper, '.badge'), null);
  await wrapper.setProps({ loading: false, error: 'Could not load' });
  assert.equal(alertText(), 'Could not load');
  assert.equal(buttonByText(wrapper, 'Set up two-factor authentication'), undefined);
});

test('single sign-on accounts get an explanation and no controls', async () => {
  await mountCard({ status: { ...off, supported: false } });
  assert.match(wrapper.text(), /single sign-on/);
  assert.equal(buttonByText(wrapper, 'Set up two-factor authentication'), undefined);
});

test('shows the administrator enrolment banner when enrolment is required', async () => {
  await mountCard({ status: { ...off, enrolment_required: true } });
  assert.match(wrapper.text(), /requires two-factor authentication for administrators/);
});

test('starting enrolment posts to /api/user/mfa/setup and shows the grouped key, account and setup link once', async () => {
  api = mockApi({ 'POST /api/user/mfa/setup': { body: setupReply } });
  const writes = installClipboard();
  await mountCard({ status: off });
  buttonByText(wrapper, 'Set up two-factor authentication').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 1);
  assert.equal($(wrapper, '[aria-label="Setup key"]').textContent, 'JBSW Y3DP EHPK 3PXP');
  assert.match(wrapper.text(), /Account: alice/);
  assert.equal($(wrapper, 'a').getAttribute('href'), setupReply.otpauth_uri);
  buttonByText(wrapper, 'Copy key').click();
  await flush();
  assert.deepEqual(writes, ['JBSWY3DPEHPK3PXP']);
});

test('a setup link that is not an otpauth:// URI is never rendered', async () => {
  api = mockApi({ 'POST /api/user/mfa/setup': { body: { ...setupReply, otpauth_uri: 'javascript:alert(1)' } } });
  await mountCard({ status: off });
  buttonByText(wrapper, 'Set up two-factor authentication').click();
  await flush();
  assert.equal($(wrapper, 'a'), null);
});

test('setup failures (403, 500, network) are shown and the button is usable again', async () => {
  for (const reply of [
    { status: 403, body: { error: 'Forbidden' } },
    { status: 500, body: { error: 'Could not generate a secret' } },
    { networkError: true },
  ]) {
    api = mockApi({ 'POST /api/user/mfa/setup': reply });
    await mountCard({ status: off });
    buttonByText(wrapper, 'Set up two-factor authentication').click();
    await flush();
    assert.ok(alertText());
    assert.equal(buttonByText(wrapper, 'Set up two-factor authentication').disabled, false);
    assert.equal($(wrapper, '#idn-mfa-code'), null);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('the setup button is disabled while the secret is requested so it is only requested once', async () => {
  const gate = deferred();
  api = mockApi({ 'POST /api/user/mfa/setup': async () => { await gate.promise; return { body: setupReply }; } });
  await mountCard({ status: off });
  const button = buttonByText(wrapper, 'Set up two-factor authentication');
  button.click();
  await flush(1);
  assert.equal(button.disabled, true);
  button.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 1);
});

async function startEnrolment() {
  buttonByText(wrapper, 'Set up two-factor authentication').click();
  await flush();
}

test('confirming needs a code, trims it, shows wrong-code errors, and keeps the setup open', async () => {
  api = mockApi({
    'POST /api/user/mfa/setup': { body: setupReply },
    'POST /api/user/mfa/enable': (req) => (req.json.code === '123456'
      ? { body: { recovery_codes: ['aaaa-1111', 'bbbb-2222'] } }
      : { status: 401, body: { error: 'Invalid verification code' } }),
  });
  await mountCard({ status: off });
  await startEnrolment();
  assert.equal(buttonByText(wrapper, 'Turn on').disabled, true, 'empty code');
  setValue($(wrapper, '#idn-mfa-code'), '   ');
  await flush();
  assert.equal(buttonByText(wrapper, 'Turn on').disabled, true, 'blank code');

  setValue($(wrapper, '#idn-mfa-code'), '000000');
  await flush();
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(alertText(), 'Invalid verification code');
  assert.ok($(wrapper, '#idn-mfa-code'), 'still enrolling');
  assert.equal(wrapper.emitted('changed'), undefined);
  assert.equal(api.callsTo('POST', '/api/user/mfa/enable').length, 1, 'a wrong code is not retried');

  setValue($(wrapper, '#idn-mfa-code'), ' 123456 ');
  await flush();
  submit($(wrapper, 'form'));
  await flush();
  assert.deepEqual(api.callsTo('POST', '/api/user/mfa/enable')[1].json, { code: '123456' });
});

test('after enabling, recovery codes are shown once; Done is locked until they are saved, then they disappear', async () => {
  api = mockApi({
    'POST /api/user/mfa/setup': { body: setupReply },
    'POST /api/user/mfa/enable': { body: { recovery_codes: ['aaaa-1111', 'bbbb-2222'] } },
  });
  const writes = installClipboard();
  await mountCard({ status: off });
  await startEnrolment();
  setValue($(wrapper, '#idn-mfa-code'), '123456');
  await flush();
  submit($(wrapper, 'form'));
  await flush();

  assert.equal(wrapper.emitted('changed').length, 1);
  assert.deepEqual($$(wrapper, '.idn-codes span').map((s) => s.textContent), ['aaaa-1111', 'bbbb-2222']);
  assert.equal($(wrapper, '#idn-mfa-code'), null);
  assert.equal(buttonByText(wrapper, 'Done').disabled, true);

  buttonByText(wrapper, 'Copy codes').click();
  await flush();
  assert.deepEqual(writes, ['aaaa-1111\nbbbb-2222']);

  setValue($(wrapper, 'input[type="checkbox"]'), true);
  await flush();
  assert.equal(buttonByText(wrapper, 'Done').disabled, false);
  buttonByText(wrapper, 'Done').click();
  await flush();
  assert.equal($$(wrapper, '.idn-codes span').length, 0);
  assert.doesNotMatch(wrapper.html(), /aaaa-1111/);
});

test('Download builds a text file named lighthouse-recovery-codes.txt from the codes', async () => {
  api = mockApi({
    'POST /api/user/mfa/setup': { body: setupReply },
    'POST /api/user/mfa/enable': { body: { recovery_codes: ['aaaa-1111'] } },
  });
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  const originalClick = HTMLAnchorElement.prototype.click;
  const blobs = [];
  const clicked = [];
  URL.createObjectURL = (blob) => { blobs.push(blob); return 'blob:fake'; };
  URL.revokeObjectURL = () => {};
  HTMLAnchorElement.prototype.click = function click() { clicked.push({ download: this.download, href: this.href }); };
  restores.push(() => {
    URL.createObjectURL = originalCreate;
    URL.revokeObjectURL = originalRevoke;
    HTMLAnchorElement.prototype.click = originalClick;
  });
  await mountCard({ status: off });
  await startEnrolment();
  setValue($(wrapper, '#idn-mfa-code'), '123456');
  submit($(wrapper, 'form'));
  await flush();
  buttonByText(wrapper, 'Download .txt').click();
  assert.equal(clicked.length, 1);
  assert.equal(clicked[0].download, 'lighthouse-recovery-codes.txt');
  assert.equal(blobs.length, 1);
  assert.match(await blobs[0].text(), /recovery codes for alice[\s\S]*aaaa-1111/);
  assert.equal($(document.body, 'a[download]'), null, 'temporary link is removed');
});

test('Cancel leaves enrolment without calling the server again', async () => {
  api = mockApi({ 'POST /api/user/mfa/setup': { body: setupReply } });
  await mountCard({ status: off });
  await startEnrolment();
  setValue($(wrapper, '#idn-mfa-code'), '12');
  buttonByText(wrapper, 'Cancel').click();
  await flush();
  assert.ok(buttonByText(wrapper, 'Set up two-factor authentication'));
  assert.equal(api.calls.length, 1);
});

test('enabled state shows remaining recovery codes and warns when they run low', async () => {
  await mountCard({ status: on });
  assert.equal($(wrapper, '.badge').textContent.trim(), 'On');
  assert.match(wrapper.text(), /8\s*of 10 recovery codes left/);
  assert.doesNotMatch(wrapper.text(), /fresh set/);
  await wrapper.setProps({ status: { ...on, recovery_codes_remaining: 2 } });
  assert.match(wrapper.text(), /fresh set/);
});

test('administrators who are required to use MFA cannot turn it off', async () => {
  await mountCard({ status: { ...on, required: true } });
  assert.equal(buttonByText(wrapper, 'Turn off').disabled, true);
  assert.match(wrapper.text(), /Required for administrators/);
});

test('turning off needs the password and a code, sends them, and reports success', async () => {
  api = mockApi({
    'POST /api/user/mfa/disable': (req) => (req.json.password === 'pw'
      ? { body: { ok: true } }
      : { status: 401, body: { error: 'Current password is incorrect' } }),
  });
  await mountCard({ status: on });
  buttonByText(wrapper, 'Turn off').click();
  await flush();
  setValue($(wrapper, '#idn-mfa-disable-password'), 'bad');
  setValue($(wrapper, '#idn-mfa-disable-code'), ' 654321 ');
  await flush();
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(alertText(), 'Current password is incorrect');
  assert.equal(wrapper.emitted('changed'), undefined);
  assert.deepEqual(api.callsTo('POST', '/api/user/mfa/disable')[0].json, { password: 'bad', code: '654321' });

  setValue($(wrapper, '#idn-mfa-disable-password'), 'pw');
  await flush();
  submit($(wrapper, 'form'));
  await flush();
  assert.equal(wrapper.emitted('changed').length, 1);
  assert.equal(sharedState.toast.title, 'Two-factor authentication is off');
  assert.equal($(wrapper, '#idn-mfa-disable-password'), null, 'form closes');
});

test('cancelling the turn-off form clears it and sends nothing', async () => {
  api = mockApi({});
  await mountCard({ status: on });
  buttonByText(wrapper, 'Turn off').click();
  await flush();
  setValue($(wrapper, '#idn-mfa-disable-password'), 'secret');
  buttonByText(wrapper, 'Cancel').click();
  await flush();
  assert.equal(api.calls.length, 0);
  buttonByText(wrapper, 'Turn off').click();
  await flush();
  assert.equal($(wrapper, '#idn-mfa-disable-password').value, '');
});

test('turn-off network failure is shown and double submit is blocked while running', async () => {
  const gate = deferred();
  api = mockApi({ 'POST /api/user/mfa/disable': async () => { await gate.promise; return { body: {} }; } });
  await mountCard({ status: on });
  buttonByText(wrapper, 'Turn off').click();
  await flush();
  setValue($(wrapper, '#idn-mfa-disable-password'), 'pw');
  setValue($(wrapper, '#idn-mfa-disable-code'), '1');
  submit($(wrapper, 'form'));
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Working').disabled, true);
  submit($(wrapper, 'form'));
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/user/mfa/disable').length, 1);
  wrapper.unmount();
  api.restore();

  api = mockApi({ 'POST /api/user/mfa/disable': { networkError: true } });
  await mountCard({ status: on });
  buttonByText(wrapper, 'Turn off').click();
  await flush();
  setValue($(wrapper, '#idn-mfa-disable-password'), 'pw');
  setValue($(wrapper, '#idn-mfa-disable-code'), '1');
  submit($(wrapper, 'form'));
  await flush();
  assert.match(alertText(), /unreachable/);
});

test('autostart begins enrolment on mount, and when the status arrives later, but not for enabled or SSO accounts', async () => {
  api = mockApi({ 'POST /api/user/mfa/setup': { body: setupReply } });
  await mountCard({ status: off, autostart: true });
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 1);
  assert.ok($(wrapper, '#idn-mfa-code'));
  wrapper.unmount();

  await mountCard({ status: null, autostart: true });
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 1);
  await wrapper.setProps({ status: off });
  await flush();
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 2);
  wrapper.unmount();

  await mountCard({ status: on, autostart: true });
  wrapper.unmount();
  await mountCard({ status: { ...off, supported: false }, autostart: true });
  assert.equal(api.callsTo('POST', '/api/user/mfa/setup').length, 2);
});
