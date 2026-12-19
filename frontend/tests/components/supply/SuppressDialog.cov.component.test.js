import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import SuppressDialog from '../../../src/features/supply/SuppressDialog.vue';
import { harness, bodyText, q, buttonByText, click, setValue, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const POST = '/api/scans/suppressions';
const mountDialog = async (props = {}) => {
  const w = h.mount(SuppressDialog, { props: { open: true, vulnId: 'CVE-2024-1111', image: '', isAdmin: true, ...props } });
  await flush();
  return w;
};
const form = () => q('form[role="dialog"]');
const submit = async () => {
  form().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const radio = (value) => q(`input[type="radio"][value="${value}"]`);

test('an admin without an image starts on "every image" and can switch to a specific image and back', async () => {
  await mountDialog();
  assert.equal(radio('global').checked, true);
  assert.equal(q('input[placeholder="nginx:1.27"]'), null);
  await click(radio('image'));
  assert.equal(radio('image').checked, true);
  assert.ok(q('input[placeholder="nginx:1.27"]'));
  await click(radio('global'));
  assert.equal(radio('global').checked, true);
  assert.equal(q('input[placeholder="nginx:1.27"]'), null);
});

test('with a fixed image the image field is not offered and admins can still widen the scope', async () => {
  const api = h.mockApi({ [`POST ${POST}`]: { body: { vuln_id: 'CVE-2024-1111' } } });
  await mountDialog({ image: 'nginx:1.27' });
  assert.equal(q('input[placeholder="nginx:1.27"]'), null);
  await click(radio('global'));
  await setValue(q('textarea'), 'accepted for now');
  await submit();
  assert.equal(api.callsTo('POST', POST)[0].json.scope, 'global');
});

test('a non-admin only sees the image scope', async () => {
  await mountDialog({ image: 'nginx:1.27', isAdmin: false });
  assert.equal(radio('global'), null);
  assert.ok(radio('image'));
});

test('an expiry outside the offered choices is rejected without calling the server', async () => {
  const api = h.mockApi({});
  await mountDialog({ image: 'nginx:1.27' });
  const select = q('select');
  select.value = 'forever';
  select.dispatchEvent(new Event('change', { bubbles: true }));
  await setValue(q('textarea'), 'accepted for now');
  await submit();
  assert.match(bodyText(), /Choose between 1 and 365 days\./);
  assert.equal(api.calls.length, 0);
});

test('an owner that is too long is rejected', async () => {
  const api = h.mockApi({});
  await mountDialog({ image: 'nginx:1.27' });
  await setValue(q('textarea'), 'accepted for now');
  await setValue(q('input[placeholder="Defaults to you"]'), 'o'.repeat(101));
  await submit();
  assert.match(bodyText(), /Keep the owner under 100 characters\./);
  assert.equal(api.calls.length, 0);
  assert.ok(buttonByText('Suppress'));
});

test('a reply without the vulnerability id still confirms using the typed one', async () => {
  h.mockApi({ [`POST ${POST}`]: { status: 201, text: 'null' } });
  const w = await mountDialog({ image: 'nginx:1.27' });
  await setValue(q('textarea'), 'accepted for now');
  await submit();
  assert.ok(w.emitted('saved'));
  assert.ok(w.emitted('close'));
});
