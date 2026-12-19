import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import MspView from '../../../src/features/reports/MspView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, setValue, gate, flush,
  confirmEl, confirmText, confirmAccept, confirmCancel,
} from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const TENANTS = '/api/msp/tenants';
const tenant = (over = {}) => ({ id: 3, slug: 'acme', name: 'Acme Corp', ...over });
const routes = (over = {}) => ({ [`GET ${TENANTS}`]: { body: { tenants: [tenant(), tenant({ id: 4, slug: 'globex', name: 'Globex' })] } }, ...over });
async function mountMsp() {
  h.mount(ConfirmDialog);
  const w = h.mount(MspView);
  await flush(6);
  return w;
}
const slugInput = () => q('[aria-label="Tenant slug"]');
const nameInput = () => q('[aria-label="Tenant name"]');
const submitForm = async () => {
  q('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const rowOf = (name) => qa('.lh-row').find((r) => r.textContent.includes(name));

test('lists tenants with slugs; empty state; loading status', async () => {
  signIn(ADMIN);
  const g = gate();
  let empty = false;
  const api = h.mockApi(routes({ [`GET ${TENANTS}`]: async () => { await g.wait(); return { body: { tenants: empty ? [] : [tenant(), tenant({ id: 4, slug: 'globex', name: 'Globex' })] } }; } }));
  h.mount(MspView);
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading tenants/);
  await g.open();
  assert.match(api.calls[0].headers.authorization, /^Bearer /);
  assert.match(rowOf('Acme Corp').textContent, /acme/);
  assert.equal(qa('.lh-row').length, 2);
  await h.done();

  signIn(ADMIN);
  empty = true;
  h.mockApi(routes({ [`GET ${TENANTS}`]: { body: { tenants: [] } } }));
  await mountMsp();
  assert.match(bodyText(), /No tenants yet\./);
});

test('load errors (403, offline) with Retry', async () => {
  signIn(ADMIN);
  let mode = 403;
  h.mockApi({ [`GET ${TENANTS}`]: () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: { tenants: [tenant()] } } : { status: 403, body: { error: 'Administrator access required' } }) });
  await mountMsp();
  assert.match(q('[role="alert"]').textContent, /Administrator access required/);
  assert.doesNotMatch(bodyText(), /No tenants yet/);
  mode = 'net';
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Retry'));
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('.lh-row').length, 1);
});

test('create validation (negative): bad slugs and names are rejected locally', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountMsp();
  const err = () => q('form [role="alert"]')?.textContent ?? '';
  await submitForm();
  assert.match(err(), /Slug must be 3-64 characters/);
  for (const bad of ['ab', '-abc', 'abc-', 'Has Space', 'UPPER', 'a'.repeat(65)]) {
    await setValue(slugInput(), bad);
    await submitForm();
    assert.match(err(), /Slug must be 3-64 characters/, bad);
  }
  await setValue(slugInput(), 'good-slug');
  await submitForm();
  assert.match(err(), /Enter a tenant name\./);
  await setValue(nameInput(), 'x'.repeat(129));
  await submitForm();
  assert.match(err(), /at most 128 characters/);
  assert.equal(api.callsTo('POST', TENANTS).length, 0);
});

test('create posts the trimmed slug and name, clears the form, toasts and reloads', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ [`POST ${TENANTS}`]: { status: 201, body: { name: 'Initech' } } }));
  await mountMsp();
  await setValue(slugInput(), '  initech  ');
  await setValue(nameInput(), '  Initech  ');
  await submitForm();
  assert.deepEqual(api.callsTo('POST', TENANTS)[0].json, { slug: 'initech', name: 'Initech' });
  assert.equal(slugInput().value, '');
  assert.equal(nameInput().value, '');
  assert.equal(sharedState.toast.title, 'Tenant created');
  assert.match(sharedState.toast.message, /"Initech" was added/);
  assert.equal(api.callsTo('GET', TENANTS).length, 2);
});

test('create errors (409 duplicate, 403, offline) are shown in the form and keep the input', async () => {
  signIn(ADMIN);
  let mode = 409;
  h.mockApi(routes({ [`POST ${TENANTS}`]: () => (mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 409 ? 'slug already in use' : 'Forbidden' } }) }));
  await mountMsp();
  await setValue(slugInput(), 'acme');
  await setValue(nameInput(), 'Acme');
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /slug already in use/);
  assert.equal(slugInput().value, 'acme');
  mode = 403;
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /Forbidden/);
  mode = 'net';
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /unreachable/);
});

test('create is single-flight', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ [`POST ${TENANTS}`]: async () => { await g.wait(); return { body: { name: 'T' } }; } }));
  await mountMsp();
  await setValue(slugInput(), 'newco');
  await setValue(nameInput(), 'NewCo');
  await submitForm();
  assert.equal(buttonByText('Creating…').disabled, true);
  assert.equal(slugInput().disabled, true);
  await submitForm();
  await g.open();
  assert.equal(api.callsTo('POST', TENANTS).length, 1);
});

test('View report loads the 7 day report, toggles it open and closed and marks aria-expanded', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({
    [`GET ${TENANTS}/:id/report`]: async () => { await g.wait(); return { body: { report: { sections: [{ id: 'a', title: 'Uptime', summary: '99% for Acme' }] } } }; },
  }));
  await mountMsp();
  const btn = () => buttonByText(/View report|Hide report|Loading/, rowOf('Acme Corp'));
  await click(btn());
  assert.equal(btn().textContent.trim(), 'Loading…');
  assert.equal(btn().disabled, true);
  await g.open();
  assert.equal(api.callsTo('GET', `${TENANTS}/3/report`)[0].query.window, '7d');
  assert.match(bodyText(), /Uptime/);
  assert.match(bodyText(), /99% for Acme/);
  assert.equal(btn().textContent.trim(), 'Hide report');
  assert.equal(btn().getAttribute('aria-expanded'), 'true');
  await click(btn());
  assert.doesNotMatch(bodyText(), /99% for Acme/);
  assert.equal(api.callsTo('GET', `${TENANTS}/3/report`).length, 1, 'closing does not refetch');
});

test('a failed report toasts the error and leaves the row closed', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${TENANTS}/:id/report`]: { status: 500, body: { error: 'tenant report failed' } } }));
  await mountMsp();
  await click(buttonByText('View report', rowOf('Acme Corp')));
  assert.equal(sharedState.toast.title, 'Report failed');
  assert.equal(sharedState.toast.message, 'tenant report failed');
  assert.ok(buttonByText('View report', rowOf('Acme Corp')));
});

test('a successful answer without a report is treated as a failure', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${TENANTS}/:id/report`]: { body: {} } }));
  await mountMsp();
  await click(buttonByText('View report', rowOf('Acme Corp')));
  assert.equal(sharedState.toast.title, 'Report failed');
});

test('Delete asks first: cancel sends nothing; confirm DELETEs, closes its report and reloads; failure toasts', async () => {
  signIn(ADMIN);
  let res = { status: 204 };
  let listed = [tenant(), tenant({ id: 4, slug: 'globex', name: 'Globex' })];
  const api = h.mockApi(routes({
    [`GET ${TENANTS}`]: () => ({ body: { tenants: listed } }),
    [`GET ${TENANTS}/:id/report`]: { body: { report: { sections: [{ id: 'a', title: 'Uptime', summary: 'r' }] } } },
    'DELETE /api/msp/tenants/:id': () => res,
  }));
  await mountMsp();
  await click(buttonByText('View report', rowOf('Acme Corp')));
  await click(buttonByText('Delete', rowOf('Acme Corp')));
  assert.match(confirmText(), /Delete tenant\?/);
  assert.match(confirmText(), /Delete "Acme Corp" and its node and member assignments/);
  await confirmCancel();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
  assert.equal(confirmEl(), null);

  res = { status: 409, body: { error: 'Tenant still has nodes' } };
  await click(buttonByText('Delete', rowOf('Acme Corp')));
  await confirmAccept();
  assert.equal(sharedState.toast.title, 'Delete failed');
  assert.equal(sharedState.toast.message, 'Tenant still has nodes');
  assert.ok(rowOf('Acme Corp'));

  res = { status: 204 };
  listed = [tenant({ id: 4, slug: 'globex', name: 'Globex' })];
  await click(buttonByText('Delete', rowOf('Acme Corp')));
  await confirmAccept();
  assert.equal(api.callsTo('DELETE', `${TENANTS}/3`).length, 2);
  assert.equal(rowOf('Acme Corp'), undefined);
  assert.doesNotMatch(bodyText(), /Uptime/, 'the deleted tenant report is closed');
});

test('unmounting while loading is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ [`GET ${TENANTS}`]: async () => { await g.wait(); return { body: { tenants: [] } }; } }));
  const w = h.mount(MspView);
  await flush();
  w.unmount();
  await g.open();
});
