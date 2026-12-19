import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import HistoryDrawer from '../../../src/features/container-editor/HistoryDrawer.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, text, signIn, signOut, gate, waitFor } from './_helpers.js';

const ago = (ms) => new Date(Date.now() - ms).toISOString();
const revisions = () => [
  { id: 7, kind: 'apply', created_at: ago(5 * 60_000), actor_name: 'alice', note: 'bump nginx', image: 'nginx:1.27', changes: [{ path: 'image' }, { path: 'env.A' }] },
  { id: 3, kind: 'initial', created_at: ago(3 * 3600_000), actor_name: '', image: 'nginx:1.25', changes: [] },
];
const plan = (over = {}) => ({
  changes: [{ path: 'image', section: 'basics', kind: 'changed', risk: 'low', old: 'nginx:1.27', new: 'nginx:1.25' }],
  findings: [],
  in_place_ok: false,
  recreate_required: true,
  ...over,
});

let api;
let wrapper;

function setup(routes = {}) {
  signIn();
  api = mockApi({
    'GET /api/containers/:id/spec/history': { body: revisions() },
    'POST /api/containers/:id/spec/revert': (req) => (req.json.dry_run
      ? { body: plan() }
      : { body: { status: 'applied', result: { message: 'reverted', data: { id: 'rev0123456789ab' } } } }),
    ...routes,
  });
  wrapper = mount(HistoryDrawer, { attachTo: document.body, props: { containerId: 'c1', containerName: 'web' } });
}

const revertButtons = () => $$('.ce-revision button');
const dialogTitles = () => $$('h2').map((h) => h.textContent);

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('HistoryDrawer shows a loading state and then each saved revision', async () => {
  const reply = gate();
  setup({ 'GET /api/containers/:id/spec/history': async () => { await reply.promise; return { body: revisions() }; } });
  await flush(1);
  assert.ok($('[aria-label="Loading the history"]'));
  reply.release();
  await waitFor(() => $$('.ce-revision').length === 2, { label: 'revisions listed' });
  assert.equal($('[aria-label="Loading the history"]'), null);
  assert.equal($('h2').textContent, 'History');
  assert.ok($('.ce-modal-drawer'));

  const items = $$('.ce-revision');
  assert.equal(items.length, 2);
  assert.equal(items[0].querySelector('strong').textContent, 'Edit');
  assert.match(items[0].querySelector('.ce-revision-meta').textContent, /5m ago · alice/);
  assert.equal(items[0].querySelector('.ce-revision-note').textContent, 'bump nginx');
  assert.match(items[0].textContent, /image, env\.A · image nginx:1\.27/);
  assert.equal(items[1].querySelector('strong').textContent, 'Original configuration');
  assert.match(items[1].querySelector('.ce-revision-meta').textContent, /3h ago · unknown/);
  assert.match(items[1].textContent, /The state before the first edit/);
  assert.equal(items[1].querySelector('.ce-revision-note'), null);
  assert.deepEqual(api.calls.map((c) => `${c.method} ${c.path}`), ['GET /api/containers/c1/spec/history']);
});

test('HistoryDrawer shows an empty state', async () => {
  setup({ 'GET /api/containers/:id/spec/history': { body: [] } });
  await flush();
  assert.match($('.ce-empty').textContent, /No edits have been recorded/);
  assert.equal(revertButtons().length, 0);
});

test('HistoryDrawer treats a non-array reply as no history', async () => {
  setup({ 'GET /api/containers/:id/spec/history': { body: { unexpected: true } } });
  await flush();
  assert.match($('.ce-empty').textContent, /No edits have been recorded/);
});

test('HistoryDrawer shows load errors (403, 404, 401, network) and Try again reloads', async () => {
  const cases = [
    [{ status: 403, body: { error: 'Not allowed to see the history' } }, /Not allowed to see the history/],
    [{ status: 404, body: { error: 'container not found' } }, /container not found/],
    [{ status: 401, body: { error: 'Authentication required' } }, /Authentication required/],
    [{ networkError: true }, /The server is unreachable\./],
  ];
  for (const [route, message] of cases) {
    setup({ 'GET /api/containers/:id/spec/history': route });
    await flush();
    const banner = $('.ce-banner-error');
    assert.match(banner.textContent, /The history could not be loaded/);
    assert.match(banner.textContent, message);
    assert.equal($('.ce-history'), null);
    wrapper.unmount();
    api.restore();
  }

  let attempt = 0;
  setup({ 'GET /api/containers/:id/spec/history': () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: revisions() }) });
  await flush();
  assert.match($('.ce-banner-error').textContent, /boom/);
  button('Try again').click();
  await flush();
  assert.equal($('.ce-banner-error'), null);
  assert.equal($$('.ce-revision').length, 2);
  assert.equal(api.callsTo('GET', '/api/containers/c1/spec/history').length, 2);
});

test('HistoryDrawer previews a revert with a dry run and opens the confirmation with the plan', async () => {
  setup();
  await flush();
  revertButtons()[0].click();
  await flush();

  const dry = api.callsTo('POST', '/api/containers/c1/spec/revert');
  assert.equal(dry.length, 1);
  assert.deepEqual(dry[0].json, { revision_id: 7, dry_run: true });
  assert.ok(dialogTitles().some((t) => /^Revert to the configuration saved 5m ago\?$/.test(t)), dialogTitles().join('|'));
  assert.match(text(), /The container will be recreated/);
  assert.equal($$('.ce-change').length, 1);
});

test('HistoryDrawer disables every revert button while one preview is running', async () => {
  const reply = gate();
  setup({ 'POST /api/containers/:id/spec/revert': async () => { await reply.promise; return { body: plan() }; } });
  await flush();
  const buttons = revertButtons();
  buttons[0].click();
  await flush(2);
  assert.equal(revertButtons()[0].textContent.trim(), 'Checking…');
  assert.ok(revertButtons().every((b) => b.disabled));
  revertButtons()[1].click();
  reply.release();
  await waitFor(() => dialogTitles().some((t) => /^Revert to the configuration/.test(t)), { label: 'revert confirmation open' });
  assert.equal(api.callsTo('POST', '/api/containers/c1/spec/revert').length, 1, 'only one preview was requested');
});

test('HistoryDrawer says so when a revision is identical to the current configuration', async () => {
  setup({ 'POST /api/containers/:id/spec/revert': { body: plan({ changes: [], recreate_required: false }) } });
  await flush();
  revertButtons()[1].click();
  await flush();
  const notice = $$('.ce-revision')[1].querySelector('[role="alert"]');
  assert.match(notice.textContent, /identical to the current configuration/);
  assert.equal($$('.ce-revision')[0].querySelector('[role="alert"]'), null, 'only the clicked revision shows the notice');
  assert.deepEqual(dialogTitles(), ['History']);
});

test('HistoryDrawer shows the first blocking finding instead of opening the confirmation', async () => {
  const blocked = plan({ findings: [{ code: 'x', severity: 'block', message: 'The image nginx:1.25 is no longer available' }] });
  setup({ 'POST /api/containers/:id/spec/revert': { body: blocked } });
  await flush();
  revertButtons()[0].click();
  await flush();
  assert.match($$('.ce-revision')[0].querySelector('[role="alert"]').textContent, /no longer available/);
  assert.deepEqual(dialogTitles(), ['History']);
});

test('HistoryDrawer explains preview failures from the server', async () => {
  const cases = [
    [{ status: 403, body: { error: 'Only administrators can revert', dangerous: ['privileged'] } }, /Only administrators can revert/],
    [{ status: 404, body: { error: 'revision not found' } }, /revision not found/],
    [{ status: 400, body: { error: 'invalid revision', field: 'revision_id' } }, /invalid revision/],
    [{ status: 501, body: { error: 'remote containers are not supported' } }, /remote containers are not supported/],
    [{ networkError: true }, /The server is unreachable\./],
  ];
  for (const [route, message] of cases) {
    setup({ 'POST /api/containers/:id/spec/revert': route });
    await flush();
    revertButtons()[0].click();
    await flush();
    assert.match($$('.ce-revision')[0].querySelector('[role="alert"]').textContent, message);
    assert.deepEqual(dialogTitles(), ['History']);
    assert.equal(revertButtons()[0].disabled, false, 'the user can try again');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('HistoryDrawer reverts with the dialog options and hands the result over on "Open container"', async () => {
  setup();
  await flush();
  revertButtons()[0].click();
  await flush();
  const note = $$('input').find((i) => i.getAttribute('maxlength') === '500');
  note.value = 'roll back';
  note.dispatchEvent(new Event('input', { bubbles: true }));
  await flush();
  button('Recreate container').click();
  await flush();

  const calls = api.callsTo('POST', '/api/containers/c1/spec/revert');
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1].json, { revision_id: 7, note: 'roll back', health_timeout: 60 });
  assert.match(text(), /rev012345678/);

  button('Open container').click();
  assert.equal(wrapper.emitted('reverted').length, 1);
  assert.equal(wrapper.emitted('reverted')[0][1], 'open');
  assert.equal(wrapper.emitted('reverted')[0][0].newId, 'rev0123456789ab');
});

test('HistoryDrawer asks the editor to reload (stay) when the finished dialog is closed after a revert', async () => {
  setup();
  await flush();
  revertButtons()[0].click();
  await flush();
  button('Recreate container').click();
  await flush();
  button('Keep editing').click();
  await flush();
  assert.equal(wrapper.emitted('reverted').length, 1);
  assert.equal(wrapper.emitted('reverted')[0][1], 'stay');
  assert.deepEqual(dialogTitles(), ['History'], 'the confirmation dialog is gone');
});

test('HistoryDrawer does not report a revert that failed, and cancelling sends nothing more', async () => {
  setup({
    'POST /api/containers/:id/spec/revert': (req) => (req.json.dry_run ? { body: plan() } : { status: 500, body: { status: 'rolled_back', error: 'unhealthy', result: { data: { reason: 'unhealthy' } } } }),
  });
  await flush();
  revertButtons()[0].click();
  await flush();
  button('Recreate container').click();
  await flush();
  assert.match(text(), /Why it was rolled back/);
  button('Back to the editor').click();
  await flush();
  assert.equal(wrapper.emitted('reverted'), undefined);

  revertButtons()[1].click();
  await flush();
  const before = api.callsTo('POST', '/api/containers/c1/spec/revert').length;
  button('Cancel').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/containers/c1/spec/revert').length, before, 'cancel sends nothing');
  assert.equal(wrapper.emitted('reverted'), undefined);
});

test('HistoryDrawer closes with Escape and the close button', async () => {
  setup();
  await flush();
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  $('[aria-label="Close dialog"]').click();
  assert.equal(wrapper.emitted('close').length, 2);
});
