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

test('lists entries with kind, size, actor and retention', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry(), entry({ id: 'e2', kind: 'volume', name: 'dbdata', size_bytes: 0, summary: 'local driver', actor_name: '' })]) },
  });
  await mountView();
  const text = bodyText();
  assert.equal(api.calls[0].path, '/api/recycle-bin');
  assert.deepEqual(api.calls[0].query, {});
  assert.match(text, /2 entries/);
  assert.match(text, /Kept 14 days/);
  assert.match(text, /web/);
  assert.match(text, /dbdata/);
  assert.match(text, /local driver/);
  assert.match(text, /by alice/);
  assert.match(text, /by system/);
  assert.equal(qa('tbody tr').length, 2);
  assert.equal(api.headers, undefined);
  assert.match(api.calls[0].headers.authorization, /^Bearer /);
});

test('empty state and filtered-empty state differ', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/recycle-bin': { body: listBody([]) } });
  await mountView();
  assert.match(bodyText(), /The recycle bin is empty/);
  await click(buttonByText('Volumes'));
  assert.match(bodyText(), /No matching entries/);
  assert.match(bodyText(), /switching the kind filter back to All/);
});

test('kind filter and include-restored toggle change the query', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ 'GET /api/recycle-bin': { body: listBody([entry()]) } });
  await mountView();
  await click(buttonByText('Stacks'));
  assert.deepEqual(api.calls.at(-1).query, { kind: 'stack' });
  const n = api.calls.length;
  await click(buttonByText('Stacks'));
  assert.equal(api.calls.length, n, 'same filter does not refetch');
  await setChecked(q('.sf-bin-toolbar input[type="checkbox"]'), true);
  assert.deepEqual(api.calls.at(-1).query, { kind: 'stack', restored: '1' });
  assert.equal(buttonByText('Stacks').getAttribute('aria-pressed'), 'true');
});

test('load errors: 403, 500 and offline show an alert with retry', async () => {
  signIn(VIEWER);
  let mode = 403;
  h.mockApi({
    'GET /api/recycle-bin': () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: listBody([]) } : { status: mode, body: { error: mode === 403 ? 'Admin access required' : 'boom' } }),
  });
  await mountView();
  assert.match(q('[role="alert"]').textContent, /Admin access required/);
  mode = 500;
  await click(buttonByText('Try again'));
  assert.match(q('[role="alert"]').textContent, /boom/);
  mode = 'net';
  await click(buttonByText('Refresh'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Try again'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /The recycle bin is empty/);
});

test('permission-dependent actions: restored, admin-only and purge visibility', async () => {
  signIn(VIEWER);
  h.mockApi({
    'GET /api/recycle-bin': {
      body: listBody(
        [
          entry({ id: 'a', name: 'ok-one' }),
          entry({ id: 'b', name: 'admin-one', can_restore: false, needs_admin: true }),
          entry({ id: 'c', name: 'done-one', restored_at: new Date().toISOString(), can_restore: true }),
          entry({ id: 'd', name: 'noperm', can_restore: false }),
        ],
        { can_purge: false },
      ),
    },
  });
  await mountView();
  assert.equal(qa('tbody tr')[0].querySelectorAll('button').length, 1, 'restore only');
  assert.equal(buttonByText('Purge'), undefined, 'purge hidden without server permission');
  const rows = qa('tbody tr').map((r) => r.textContent);
  assert.match(rows[1], /Admin only/);
  assert.match(rows[1], /Administrator required/);
  assert.match(rows[2], /Restored/);
  assert.match(rows[2], /Already restored/);
  assert.match(rows[3], /No restore permission/);
  assert.equal(qa('button').filter((b) => /Restore…/.test(b.textContent)).length, 1);
});

test('hub mode shows the node badge, standalone does not', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/recycle-bin': { body: listBody([entry({ node_id: 'node-7' })]) } });
  sharedState.deploymentMode = 'hub';
  await mountView();
  assert.match(bodyText(), /node-7/);
  await h.done();
  signIn(ADMIN);
  h.mockApi({ 'GET /api/recycle-bin': { body: listBody([entry({ node_id: 'node-7' })]) } });
  await mountView();
  assert.doesNotMatch(bodyText(), /node-7/);
});

test('restore: cancel (button, Escape) sends nothing; confirm posts and links to the container', async () => {
  signIn(ADMIN);
  sharedState.envStartPermission = true;
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry({ id: 'e/1' })]) },
    'POST /api/recycle-bin/:id/restore': { body: { message: 'Container web restored', kind: 'container', id: 'abc123', warnings: ['volume missing'], started: true } },
  });
  await mountView();

  await click(buttonByText('Restore…'));
  assert.ok(q('[role="dialog"]'));
  assert.match(q('[role="dialog"]').textContent, /Restore container “web”\?/);
  await click(buttonByText('Cancel'));
  assert.equal(q('[role="dialog"]'), null);

  await click(buttonByText('Restore…'));
  await key(window, 'Escape');
  assert.equal(q('[role="dialog"]'), null, 'Escape closes the dialog');
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);

  await click(buttonByText('Restore…'));
  assert.match(q('[role="dialog"]').textContent, /left stopped/);
  await setChecked(q('[role="dialog"] input[type="checkbox"]'), true);
  assert.match(q('[role="dialog"]').textContent, /and start it/);
  await click(buttonByText('Confirm restore'));

  const posts = api.calls.filter((c) => c.method === 'POST');
  assert.equal(posts.length, 1);
  assert.equal(posts[0].path, '/api/recycle-bin/e%2F1/restore');
  assert.deepEqual(posts[0].json, { start: true });
  assert.equal(q('[role="dialog"]'), null);
  assert.match(q('.sf-outcome-ok').textContent, /Container web restored/);
  assert.match(bodyText(), /volume missing/);
  assert.equal(q('.sf-bin-link').getAttribute('href'), '/containers/abc123');
  assert.equal(sharedState.toast.title, 'Restored');
  assert.equal(api.callsTo('GET', '/api/recycle-bin').length, 2, 'the list reloads after a restore');
});

test('start-after-restore is locked without start permission and body.start stays false', async () => {
  signIn({ ...VIEWER, can_start: true });
  sharedState.envStartPermission = false;
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry()]) },
    'POST /api/recycle-bin/:id/restore': { body: { message: 'ok', kind: 'container', id: 'x' } },
  });
  await mountView();
  await click(buttonByText('Restore…'));
  const box = q('[role="dialog"] input[type="checkbox"]');
  assert.equal(box.disabled, true);
  assert.match(q('[role="dialog"]').textContent, /requires start permission/);
  await click(buttonByText('Confirm restore'));
  assert.deepEqual(api.callsTo('POST', '/api/recycle-bin/e1/restore')[0].json, { start: false });
});

test('volume and stack restore dialogs warn and send an empty body', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry({ id: 'v1', kind: 'volume', name: 'dbdata' }), entry({ id: 's1', kind: 'stack', name: 'shop' })]) },
    'POST /api/recycle-bin/:id/restore': { body: { message: 'Stack back', kind: 'stack', stack_id: 5 } },
  });
  await mountView();
  await click(qa('tbody tr')[0].querySelector('.sf-btn-primary'));
  assert.match(q('[role="dialog"]').textContent, /Empty volume only/);
  assert.equal(q('[role="dialog"] input[type="checkbox"]'), null);
  await click(buttonByText('Cancel'));
  await click(qa('tbody tr')[1].querySelector('.sf-btn-primary'));
  await click(buttonByText('Confirm restore'));
  assert.deepEqual(api.callsTo('POST', '/api/recycle-bin/s1/restore')[0].json, {});
  assert.equal(q('.sf-bin-link').getAttribute('href'), '/stacks');
});

test('restore failures: 409 conflict with explanation, 403 and offline', async () => {
  signIn(ADMIN);
  let mode = 409;
  h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry()]) },
    'POST /api/recycle-bin/:id/restore': () =>
      mode === 'net'
        ? { networkError: true }
        : { status: mode, body: { error: mode === 409 ? 'A container named web already exists' : 'Forbidden', explanation: mode === 409 ? { title: 'Name clash', cause: 'dup', fix: 'rename', severity: 'warn' } : undefined } },
  });
  await mountView();
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  assert.match(q('.sf-outcome-bad').textContent, /already exists/);
  assert.match(bodyText(), /Name clash/);
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.title, 'Restore failed');
  assert.equal(q('.sf-bin-link'), null);

  mode = 403;
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  assert.match(q('.sf-outcome-bad').textContent, /Forbidden/);
  assert.doesNotMatch(bodyText(), /Name clash/);

  mode = 'net';
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  assert.match(q('.sf-outcome-bad').textContent, /unreachable/);
});

test('restore button is disabled while processing: no double submit and no dismiss', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry()]) },
    'POST /api/recycle-bin/:id/restore': async () => { await g.wait(); return { body: { message: 'ok', kind: 'container', id: 'x' } }; },
  });
  await mountView();
  await click(buttonByText('Restore…'));
  await click(buttonByText('Confirm restore'));
  const busy = buttonByText(/Restoring/);
  assert.equal(busy.disabled, true);
  assert.equal(buttonByText('Cancel').disabled, true);
  await click(busy);
  await key(window, 'Escape');
  assert.ok(q('[role="dialog"]'), 'Escape is ignored while busy');
  await g.open();
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 1);
  assert.equal(q('[role="dialog"]'), null);
});

test('purge: cancel sends nothing; confirm issues DELETE and reports success', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry({ id: 'p1', name: 'old' })]) },
    'DELETE /api/recycle-bin/:id': { body: { message: 'Gone for good' } },
  });
  await mountView();
  await click(buttonByText('Purge'));
  assert.match(q('[role="dialog"]').textContent, /Permanently remove container "old" from the recycle bin\? This cannot be undone\./);
  await click(buttonByText('Cancel'));
  assert.equal(api.calls.filter((c) => c.method === 'DELETE').length, 0);

  await click(buttonByText('Purge'));
  await click(buttonByText('Purge permanently'));
  assert.equal(api.callsTo('DELETE', '/api/recycle-bin/p1').length, 1);
  assert.match(q('.sf-outcome-ok').textContent, /Gone for good/);
  assert.equal(sharedState.toast.title, 'Purged');
  assert.equal(q('[role="dialog"]'), null);
});

test('purge failure shows the server error; opening purge closes a restore dialog', async () => {
  signIn(ADMIN);
  h.mockApi({
    'GET /api/recycle-bin': { body: listBody([entry({ id: 'p1' })]) },
    'DELETE /api/recycle-bin/:id': { status: 403, body: { error: 'Only admins can purge' } },
  });
  await mountView();
  await click(buttonByText('Restore…'));
  await click(buttonByText('Purge'));
  assert.equal(qa('[role="dialog"]').length, 1);
  assert.match(q('[role="dialog"]').textContent, /Purge “web”/);
  await click(buttonByText('Purge permanently'));
  assert.match(q('.sf-outcome-bad').textContent, /Only admins can purge/);
  assert.equal(sharedState.toast.title, 'Purge failed');
});

test('Tab inside the dialog stays within it', async () => {
  signIn(ADMIN);
  h.mockApi({ 'GET /api/recycle-bin': { body: listBody([entry()]) } });
  await mountView();
  await click(buttonByText('Restore…'));
  const dialog = q('[role="dialog"]');
  const last = buttonByText('Confirm restore');
  last.focus();
  await key(dialog, 'Tab');
  assert.ok(dialog.contains(document.activeElement), 'focus wrapped to the first control inside');
  assert.notEqual(document.activeElement, last);
});

test('unmounting stops reacting to Escape and to late responses', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({ 'GET /api/recycle-bin': async () => { await g.wait(); return { body: listBody([entry()]) }; } });
  const { wrapper } = await h.mountWithRouter(RecycleBinView);
  wrapper.unmount();
  await g.open();
  assert.equal(api.calls.length, 1);
  await key(window, 'Escape');
});
