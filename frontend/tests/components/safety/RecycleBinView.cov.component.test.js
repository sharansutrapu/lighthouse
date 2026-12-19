import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import RecycleBinView from '../../../src/features/safety/RecycleBinView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, key, setChecked, flush, gate } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const entry = (over) => ({ id: 'e1', kind: 'container', name: 'web', created_at: new Date().toISOString(), actor_name: 'alice', can_restore: true, size_bytes: 2048, ...over });
const listBody = (entries, extra = {}) => ({ entries, retention_days: 14, can_purge: true, ...extra });

async function mountView() {
  const { wrapper, router } = await h.mountWithRouter(RecycleBinView);
  await flush();
  return { wrapper, router };
}

const mousedown = async (el) => {
  el.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true }));
  await flush();
};

test('an empty or null payload shows an empty bin with the default retention', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/recycle-bin': { text: 'null' } });
  await mountView();
  assert.match(bodyText(), /The recycle bin is empty/);
  assert.match(bodyText(), /Kept 30 days/);
  assert.match(bodyText(), /0 entries/);
});

test('a nonsensical retention keeps the default; purge follows the account role when the server does not say', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/recycle-bin': { body: { entries: [entry()], retention_days: 0 } } });
  await mountView();
  assert.match(bodyText(), /Kept 30 days/);
  assert.ok(buttonByText('Purge'), 'admins can purge');
  await h.done();

  signIn(VIEWER);
  h.mockApi({ 'GET /api/recycle-bin': { body: { entries: [entry()], retention_days: 'soon' } } });
  await mountView();
  assert.match(bodyText(), /Kept 30 days/);
  assert.equal(buttonByText('Purge'), undefined, 'non-admins cannot purge');
});

test('including restored entries alone gives the generic empty message without the filter hint', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/recycle-bin': { body: listBody([]) } });
  await mountView();
  await setChecked(q('.sf-bin-toolbar input[type="checkbox"]'), true);
  assert.match(bodyText(), /No matching entries/);
  assert.doesNotMatch(bodyText(), /switching the kind filter/);
});

test('rows tolerate unknown kinds, bad dates and expiring entries', async () => {
  signIn(ADMIN);
  h.mockApi({
    'GET /api/recycle-bin': {
      body: listBody([
        entry({ id: 'a', kind: 'thing', name: 'odd', restored_at: 'not-a-date', can_restore: true }),
        entry({ id: 'b', name: 'soon', expires_at: new Date(Date.now() + 5.5 * 3600000).toISOString() }),
        entry({ id: 'c', name: 'note', note: 'Custom note from the server' }),
      ]),
    },
  });
  await mountView();
  const rows = qa('tbody tr');
  assert.match(rows[0].textContent, /thing/);
  assert.match(rows[0].textContent, /Restored/);
  assert.equal(rows[0].querySelector('.badge-success').getAttribute('title'), '', 'an invalid timestamp has no tooltip text');
  assert.doesNotMatch(rows[0].textContent, /Recreated from|comes back|empty volume/i);
  assert.match(rows[1].textContent, /Expires in 5h/);
  assert.match(rows[2].textContent, /Custom note from the server/);
});

test('clicking the backdrop or pressing Escape on it closes the restore dialog; clicks inside do not', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ 'GET /api/recycle-bin': { body: listBody([entry()]) } });
  await mountView();
  await click(buttonByText('Restore…'));
  await mousedown(q('.sf-modal'));
  assert.ok(q('[role="dialog"]'), 'a press inside the dialog keeps it open');
  await mousedown(q('.sf-modal-backdrop'));
  assert.equal(q('[role="dialog"]'), null);

  await click(buttonByText('Restore…'));
  q('.sf-modal-backdrop').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(q('[role="dialog"]'), null);
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);
});

test('purge dialog: backdrop and Escape close it, Tab stays inside, Escape on the window works', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ 'GET /api/recycle-bin': { body: listBody([entry()]) } });
  await mountView();
  await click(buttonByText('Purge'));
  await mousedown(q('.sf-modal-backdrop'));
  assert.equal(q('[role="dialog"]'), null);

  await click(buttonByText('Purge'));
  q('.sf-modal-backdrop').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await flush();
  assert.equal(q('[role="dialog"]'), null);

  await click(buttonByText('Purge'));
  const dialog = q('[role="dialog"]');
  const last = buttonByText('Purge permanently');
  last.focus();
  await key(dialog, 'Tab');
  assert.ok(dialog.contains(document.activeElement));
  assert.notEqual(document.activeElement, last);
  await key(window, 'Escape');
  assert.equal(q('[role="dialog"]'), null);
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);
});

test('while a purge runs the dialog cannot be dismissed and a second confirm does nothing', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry({ id: 'p1' })]) },
    'DELETE /api/recycle-bin/:id': async () => { await g.wait(); return { status: 204 }; },
  });
  await mountView();
  await click(buttonByText('Purge'));
  await click(buttonByText('Purge permanently'));
  const busy = buttonByText(/Purging/);
  assert.equal(busy.disabled, true);
  assert.equal(buttonByText('Cancel').disabled, true);
  await click(busy);
  await mousedown(q('.sf-modal-backdrop'));
  q('.sf-modal-backdrop').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await key(window, 'Escape');
  assert.ok(q('[role="dialog"]'), 'still open while busy');
  await g.open();
  assert.equal(api.callsTo('DELETE', '/api/recycle-bin/p1').length, 1);
  assert.equal(q('[role="dialog"]'), null);
  assert.match(q('.sf-outcome-ok').textContent, /removed from the recycle bin/i);
});

test('the restore backdrop ignores presses while a restore runs', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry()]) },
    'POST /api/recycle-bin/:id/restore': async () => { await g.wait(); return { body: { message: 'ok', kind: 'container', id: 'x' } }; },
  });
  await mountView();
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  await mousedown(q('.sf-modal-backdrop'));
  q('.sf-modal-backdrop').dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  await flush();
  assert.ok(q('[role="dialog"]'));
  await g.open();
  assert.equal(q('[role="dialog"]'), null);
});

test('a restore with warnings but no link target shows no link; other kinds link nowhere', async () => {
  signIn(ADMIN);
  let reply = { message: 'Network back', kind: 'network', id: 'n1', warnings: [] };
  h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry({ kind: 'network', name: 'lan' })]) },
    'POST /api/recycle-bin/:id/restore': () => ({ body: reply }),
  });
  await mountView();
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  assert.match(q('.sf-outcome-ok').textContent, /Network back/);
  assert.equal(q('.sf-bin-links'), null);
  assert.equal(q('.sf-bin-warnings'), null);

  reply = { message: 'Odd', kind: 'volume', stack_id: 3 };
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  assert.ok(q('.sf-bin-links'));
  assert.equal(q('.sf-bin-link'), null);

  reply = { message: 'No id', kind: 'container' };
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  assert.equal(q('.sf-bin-links'), null);
});

test('a restore that finishes after the page is closed changes nothing', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry()]) },
    'POST /api/recycle-bin/:id/restore': async () => { await g.wait(); return { body: { message: 'ok', kind: 'container', id: 'x' } }; },
  });
  const { wrapper } = await mountView();
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  wrapper.unmount();
  await g.open();
  assert.equal(api.callsTo('GET', '/api/recycle-bin').length, 1, 'no reload after unmount');
  assert.notEqual(sharedState.toast.title, 'Restored');
});

test('a purge that finishes after the page is closed changes nothing', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry()]) },
    'DELETE /api/recycle-bin/:id': async () => { await g.wait(); return { body: {} }; },
  });
  const { wrapper } = await mountView();
  await click(buttonByText('Purge'));
  await click(buttonByText('Purge permanently'));
  wrapper.unmount();
  await g.open();
  assert.equal(api.callsTo('GET', '/api/recycle-bin').length, 1);
  assert.notEqual(sharedState.toast.title, 'Purged');
});

test('an older list answer that arrives after a newer one is ignored', async () => {
  signIn(ADMIN);
  const slow = gate();
  let calls = 0;
  h.mockApi({
    'GET /api/recycle-bin': async () => {
      calls += 1;
      if (calls === 1) {
        await slow.wait();
        return { body: listBody([entry({ id: 'old', name: 'stale-entry' })]) };
      }
      return { body: listBody([entry({ id: 'new', name: 'fresh-entry' })]) };
    },
  });
  await h.mountWithRouter(RecycleBinView);
  await flush();
  await click(buttonByText('Stacks'));
  assert.match(bodyText(), /fresh-entry/);
  await slow.open();
  assert.match(bodyText(), /fresh-entry/);
  assert.doesNotMatch(bodyText(), /stale-entry/);
});
