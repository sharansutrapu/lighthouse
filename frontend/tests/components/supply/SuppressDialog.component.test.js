import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SuppressDialog from '../../../src/features/supply/SuppressDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, key, setValue, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const POST = '/api/scans/suppressions';
const mountDialog = async (props = {}) => {
  const w = h.mount(SuppressDialog, { props: { open: true, vulnId: 'CVE-2024-1111', image: 'nginx:1.27', isAdmin: false, ...props } });
  await flush();
  return w;
};
const form = () => q('form[role="dialog"]');
const submit = async () => {
  form().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const reason = () => q('textarea');

test('closed dialog renders nothing', async () => {
  await mountDialog({ open: false });
  assert.equal(form(), null);
});

test('open dialog prefills the vulnerability and image and focuses the reason', async () => {
  await mountDialog();
  assert.equal(form().getAttribute('aria-modal'), 'true');
  assert.equal(q('input[placeholder="CVE-2024-12345"]').value, 'CVE-2024-1111');
  assert.match(bodyText(), /This image only nginx:1.27/);
  assert.equal(document.activeElement, reason());
  assert.equal(q('select').value, '30');
  assert.equal(qa('option').length, 5);
});

test('without a vulnerability id the id field is focused first', async () => {
  await mountDialog({ vulnId: '' });
  assert.equal(document.activeElement, q('input[placeholder="CVE-2024-12345"]'));
});

test('negative validation: bad id, short reason and missing image each show a message and send nothing', async () => {
  const api = h.mockApi({});
  await mountDialog({ vulnId: 'x', image: '' });
  await submit();
  const text = bodyText();
  assert.match(text, /Enter a vulnerability ID such as CVE-2024-1234\./);
  assert.match(text, /A reason is required\./);
  assert.match(text, /An image is required\./);
  assert.equal(q('input[placeholder="CVE-2024-12345"]').getAttribute('aria-invalid'), 'true');
  assert.equal(document.activeElement, q('input[placeholder="CVE-2024-12345"]'), 'focus goes to the first invalid field');
  assert.equal(api.calls.length, 0);

  await setValue(q('input[placeholder="CVE-2024-12345"]'), 'CVE-2024-9999');
  await setValue(reason(), 'x'.repeat(501));
  await submit();
  assert.match(bodyText(), /Keep the reason under 500 characters/);
  await setValue(q('input[placeholder="nginx:1.27"]'), 'redis:7');
  await setValue(reason(), 'ok reason');
  await setValue(q('input[maxlength="100"]'), 'o'.repeat(101));
  await submit();
  assert.match(bodyText(), /Keep the owner under 100 characters/);
  assert.equal(api.calls.length, 0);
});

test('positive: submits the normalised payload, toasts, emits saved then close', async () => {
  signIn(VIEWER);
  const api = h.mockApi({ [`POST ${POST}`]: { status: 201, body: { id: 5, vuln_id: 'CVE-2024-1111' } } });
  const w = await mountDialog();
  await setValue(reason(), '  not   reachable  in this service ');
  await setValue(q('select'), '90');
  await setValue(q('input[maxlength="100"]'), ' alice ');
  await click(buttonByText('Suppress'));
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].method, 'POST');
  assert.deepEqual(api.calls[0].json, {
    vuln_id: 'CVE-2024-1111',
    scope: 'image',
    reason: 'not reachable in this service',
    expires_in_days: 90,
    image: 'nginx:1.27',
    owner: 'alice',
  });
  assert.deepEqual(w.emitted('saved')[0][0], { id: 5, vuln_id: 'CVE-2024-1111' });
  assert.equal(w.emitted('close').length, 1);
  assert.equal(sharedState.toast.title, 'Suppressed');
  assert.match(sharedState.toast.message, /CVE-2024-1111 is hidden until it expires/);
});

test('lower-case ids are upper-cased and the owner is omitted when blank', async () => {
  const api = h.mockApi({ [`POST ${POST}`]: { body: {} } });
  await mountDialog({ vulnId: 'cve-2024-2222' });
  await setValue(reason(), 'fine');
  await submit();
  assert.equal(api.calls[0].json.vuln_id, 'CVE-2024-2222');
  assert.equal('owner' in api.calls[0].json, false);
});

test('"Every image" scope is offered to admins only and defaults on when no image is known', async () => {
  await mountDialog({ isAdmin: false });
  assert.equal(qa('input[type="radio"]').length, 1);
  await h.done();

  const api = h.mockApi({ [`POST ${POST}`]: { body: {} } });
  await mountDialog({ isAdmin: true, image: '' });
  assert.equal(qa('input[type="radio"]').length, 2);
  assert.equal(qa('input[type="radio"]')[1].checked, true, 'global is preselected for an admin without an image');
  await setValue(reason(), 'fleet wide risk');
  await submit();
  assert.deepEqual(api.calls[0].json, { vuln_id: 'CVE-2024-1111', scope: 'global', reason: 'fleet wide risk', expires_in_days: 30 });
});

test('server errors (400, 403 and offline) are shown in a banner and the dialog stays open', async () => {
  let mode = 400;
  const api = h.mockApi({
    [`POST ${POST}`]: () => (mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 400 ? 'reason too vague' : 'Administrator access required' } }),
  });
  const w = await mountDialog();
  await setValue(reason(), 'fine');
  await submit();
  assert.match(q('[role="alert"]').textContent, /reason too vague/);
  mode = 403;
  await submit();
  assert.match(q('[role="alert"]').textContent, /Administrator access required/);
  mode = 'net';
  await submit();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  assert.equal(w.emitted('saved'), undefined);
  assert.equal(w.emitted('close'), undefined);
  assert.equal(buttonByText('Suppress').disabled, false);
  assert.equal(api.calls.length, 3);
});

test('saving disables the button, ignores a second submit and refuses to close', async () => {
  const g = gate();
  const api = h.mockApi({ [`POST ${POST}`]: async () => { await g.wait(); return { body: {} }; } });
  const w = await mountDialog();
  await setValue(reason(), 'fine');
  await submit();
  assert.equal(buttonByText(/Saving/).disabled, true);
  await submit();
  await click(buttonByText('Cancel'));
  await key(form(), 'Escape');
  q('.sd-overlay').dispatchEvent(new MouseEvent('click', { bubbles: true }));
  assert.equal(w.emitted('close'), undefined);
  await g.open();
  assert.equal(api.calls.length, 1);
  assert.equal(w.emitted('close').length, 1);
});

test('Cancel, Escape and a click on the backdrop close without a request; clicks inside do not', async () => {
  const api = h.mockApi({});
  const w = await mountDialog();
  await click(buttonByText('Cancel'));
  await key(form(), 'Escape');
  q('.sd-overlay').dispatchEvent(new MouseEvent('click', { bubbles: true }));
  await flush();
  assert.equal(w.emitted('close').length, 3);
  form().dispatchEvent(new MouseEvent('click', { bubbles: true }));
  assert.equal(w.emitted('close').length, 3);
  assert.equal(api.calls.length, 0);
});

test('Tab wraps around inside the dialog', async () => {
  await mountDialog();
  const items = qa('input:not([disabled]), select, textarea, button:not([disabled])', form());
  items.at(-1).focus();
  await key(form(), 'Tab');
  assert.ok(form().contains(document.activeElement));
  assert.equal(document.activeElement, items[0]);
  items[0].focus();
  await key(form(), 'Tab', { shiftKey: true });
  assert.equal(document.activeElement, items.at(-1));
});

test('reopening resets the form and clears old errors', async () => {
  const w = await mountDialog();
  await setValue(reason(), 'abandon me');
  await submit();
  await w.setProps({ open: false });
  assert.equal(form(), null);
  await w.setProps({ open: true, vulnId: 'CVE-2025-0001' });
  await flush();
  assert.equal(reason().value, '');
  assert.equal(q('input[placeholder="CVE-2024-12345"]').value, 'CVE-2025-0001');
  assert.equal(q('.sd-error'), null);
});
