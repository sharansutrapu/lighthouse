import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import OnCallView from '../../../src/features/reports/OnCallView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, setValue, gate, flush,
  confirmEl, confirmText, confirmAccept, confirmCancel,
} from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const ROT = '/api/oncall/rotations';
const rot = (over = {}) => ({ id: 2, name: 'Platform', cadence: 'weekly', members_csv: 'alice, bob ,carol', current_on_call: 'bob', ...over });
const routes = (over = {}) => ({ [`GET ${ROT}`]: { body: { rotations: [rot(), rot({ id: 3, name: 'Data', cadence: 'daily', members_csv: 'dave', current_on_call: '' })] } }, ...over });
async function mountOnCall() {
  h.mount(ConfirmDialog);
  const w = h.mount(OnCallView);
  await flush(6);
  return w;
}
const nameInput = () => q('[aria-label="Rotation name"]');
const membersInput = () => q('[aria-label="Members (comma separated)"]');
const submitForm = async () => {
  q('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};

test('lists rotations with cadence, the current on-call and the member order', async () => {
  signIn(VIEWER);
  const api = h.mockApi(routes());
  await mountOnCall();
  assert.equal(api.calls[0].path, ROT);
  const rows = qa('.lh-row').map((r) => r.textContent.replace(/\s+/g, ' '));
  assert.match(rows[0], /Platform\s*\(weekly\)/);
  assert.match(rows[0], /Current on-call: bob/);
  assert.match(rows[0], /Rotation: alice → bob → carol/);
  assert.match(rows[1], /Current on-call: nobody/);
});

test('non-admins only read: no create form and no delete buttons', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  await mountOnCall();
  assert.equal(q('form'), null);
  assert.equal(buttonByText('Delete'), undefined);
  assert.equal(buttonByText('Add Rotation'), undefined);
});

test('empty state, loading status and load errors with Retry', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'empty';
  h.mockApi({ [`GET ${ROT}`]: async () => { await g.wait(); return mode === 'empty' ? { body: { rotations: [] } } : mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: { rotations: [rot()] } } : { status: 500, body: { error: 'oncall store down' } }; } });
  h.mount(OnCallView);
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading rotations/);
  await g.open();
  assert.match(bodyText(), /No on-call rotations have been set up\./);
  await h.done();

  signIn(ADMIN);
  mode = 'err';
  const g2 = gate();
  h.mockApi({ [`GET ${ROT}`]: async () => { await g2.wait(); return mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: { rotations: [rot()] } } : { status: 500, body: { error: 'oncall store down' } }; } });
  h.mount(OnCallView);
  await g2.open();
  assert.match(q('[role="alert"]').textContent, /oncall store down/);
  assert.doesNotMatch(bodyText(), /No on-call rotations/);
  mode = 'net';
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Retry'));
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('.lh-row').length, 1);
});

test('create validation (negative): name and members are required', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountOnCall();
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /Enter a rotation name\./);
  await setValue(nameInput(), '   ');
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /Enter a rotation name\./);
  await setValue(nameInput(), 'Core');
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /Add at least one member\./);
  await setValue(membersInput(), ' , ,, ');
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /Add at least one member\./);
  assert.equal(api.callsTo('POST', ROT).length, 0);
});

test('create posts trimmed name, cadence and a de-duplicated member list; clears the form, toasts, reloads', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ [`POST ${ROT}`]: { status: 201, body: {} } }));
  await mountOnCall();
  await setValue(nameInput(), '  Core  ');
  await setValue(q('[aria-label="Cadence"]'), 'daily');
  await setValue(membersInput(), 'alice,  Bob, ALICE , bob ,carol');
  await submitForm();
  assert.deepEqual(api.callsTo('POST', ROT)[0].json, { name: 'Core', cadence: 'daily', members_csv: 'alice, Bob, carol' });
  assert.equal(nameInput().value, '');
  assert.equal(membersInput().value, '');
  assert.equal(sharedState.toast.title, 'Rotation added');
  assert.equal(api.callsTo('GET', ROT).length, 2);
  assert.equal(q('form [role="alert"]'), null);
});

test('create errors (400, 403, offline) are shown and keep the input', async () => {
  signIn(ADMIN);
  let mode = 400;
  h.mockApi(routes({ [`POST ${ROT}`]: () => (mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 400 ? 'unknown member bob' : 'Forbidden' } }) }));
  await mountOnCall();
  await setValue(nameInput(), 'Core');
  await setValue(membersInput(), 'bob');
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /unknown member bob/);
  assert.equal(nameInput().value, 'Core');
  mode = 403;
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /Forbidden/);
  mode = 'net';
  await submitForm();
  assert.match(q('form [role="alert"]').textContent, /unreachable/);
  assert.equal(sharedState.toast.visible, false);
});

test('create is single-flight and locks the inputs', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({ [`POST ${ROT}`]: async () => { await g.wait(); return { body: {} }; } }));
  await mountOnCall();
  await setValue(nameInput(), 'Core');
  await setValue(membersInput(), 'bob');
  await submitForm();
  assert.equal(buttonByText('Adding…').disabled, true);
  assert.equal(nameInput().disabled, true);
  await submitForm();
  await g.open();
  assert.equal(api.callsTo('POST', ROT).length, 1);
});

test('Delete asks first: cancel sends nothing; confirm DELETEs and reloads; failure toasts', async () => {
  signIn(ADMIN);
  let res = { status: 204 };
  let listed = [rot(), rot({ id: 3, name: 'Data' })];
  const api = h.mockApi(routes({ [`GET ${ROT}`]: () => ({ body: { rotations: listed } }), 'DELETE /api/oncall/rotations/:id': () => res }));
  await mountOnCall();
  await click(qa('button').filter((b) => b.textContent.trim() === 'Delete')[0]);
  assert.match(confirmText(), /Delete rotation\?/);
  assert.match(confirmText(), /Delete the "Platform" on-call rotation\?/);
  await confirmCancel();
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
  assert.equal(confirmEl(), null);

  res = { status: 403, body: { error: 'Not allowed to delete' } };
  await click(qa('button').filter((b) => b.textContent.trim() === 'Delete')[0]);
  await confirmAccept();
  assert.equal(sharedState.toast.title, 'Delete failed');
  assert.equal(sharedState.toast.message, 'Not allowed to delete');
  assert.equal(qa('.lh-row').length, 2);

  res = { status: 204 };
  listed = [rot({ id: 3, name: 'Data' })];
  await click(qa('button').filter((b) => b.textContent.trim() === 'Delete')[0]);
  await confirmAccept();
  assert.equal(api.callsTo('DELETE', `${ROT}/2`).length, 2);
  assert.equal(qa('.lh-row').length, 1);
  assert.doesNotMatch(bodyText(), /Platform/);
});

test('unmounting while loading is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${ROT}`]: async () => { await g.wait(); return { body: { rotations: [] } }; } });
  const w = h.mount(OnCallView);
  await flush();
  w.unmount();
  await g.open();
});
