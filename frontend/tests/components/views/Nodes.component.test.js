import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import Nodes from '../../../src/views/Nodes.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { confirmState, resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import {
  resetSession, signIn, mountView, text, findButton, bodyButton, gate, dialogEl, setEl, submitEl, pressKey, ADMIN,
} from './_helpers.js';

const hub = { id: 'hub-1', role: 'hub', connected: true, container_count: 5 };
const edgeA = {
  id: 'edge-a', role: 'spoke', connected: true, display_name: 'Edge A', last_ip: '10.0.0.1', version: '1.2.3', labels: { env: 'prod', gpu: '' },
  container_count: 3, last_seen: '2026-01-02T03:04:05Z', auth_method: 'shared', policy: { shell: false, start: true },
};
const edgeB = { id: 'edge-b', role: 'spoke', connected: false, maintenance: true, labels: { env: 'dev' }, token_enrolled: true, container_count: 0, last_seen: '1970-01-01T00:00:00Z' };
const tokenActive = { id: 7, node_name: 'edge-a', prefix: 'lh_abc', status: 'active', connected: true, note: 'rack 4', last_used_at: '2026-01-02T00:00:00Z', last_ip: '10.0.0.1', created_at: '2026-01-01T00:00:00Z', created_by: 'root' };
const tokenRevoked = { id: 8, node_name: 'edge-b', prefix: 'lh_def', status: 'revoked', created_at: '2026-01-01T00:00:00Z' };

let api;
let wrapper;

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
  sharedState.localNodeId = 'hub-1';
  sharedState.deploymentMode = 'hub';
});
afterEach(() => {
  resolveConfirm(false);
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

const routes = (extra = {}) => ({
  'GET /api/admin/nodes': { body: [hub, edgeA, edgeB] },
  'GET /api/admin/nodes/tokens': { body: [tokenActive, tokenRevoked] },
  'GET /api/admin/nodes/posture': { body: { findings: [] } },
  ...extra,
});
async function open(extra = {}, options = {}) {
  api = mockApi(routes(extra));
  ({ wrapper } = await mountView(Nodes, options));
}
const nodeRows = () => wrapper.findAll('.nodes-table:not(.tokens-table) tbody tr');
const tokenRows = () => wrapper.findAll('.tokens-table tbody tr');
const rowFor = (id) => nodeRows().find((r) => r.text().includes(id));
const rowBtn = (id, label) => rowFor(id).findAll('button').find((b) => b.text().includes(label));
const summaryValue = (label) => wrapper.findAll('.node-summary > div').find((d) => d.find('span').text() === label).find('strong').text();
const toast = () => ({ ...sharedState.toast });
const nodeCalls = (method, path) => api.callsTo(method, path);
const tick = async (n = 6) => {
  for (let i = 0; i < n; i += 1) await new Promise((r) => setImmediate(r));
};

test('renders the summary, node rows with status, auth, version, labels and actions', async () => {
  await open();
  assert.equal(summaryValue('Known nodes'), '3');
  assert.equal(summaryValue('Connected'), '2');
  assert.equal(summaryValue('Offline'), '1');
  assert.equal(summaryValue('Maintenance'), '1');
  assert.equal(summaryValue('Workloads'), '8');
  assert.equal(nodeRows().length, 3);

  const hubRow = rowFor('hub-1').text();
  assert.match(hubRow, /Current control plane/);
  assert.match(hubRow, /Now/);
  assert.match(hubRow, /Hub$/);
  assert.equal(rowFor('hub-1').findAll('button').filter((b) => !b.classes().includes('label-chip')).length, 0, 'the hub row has no actions');

  const a = rowFor('edge-a').text();
  assert.match(a, /Edge A/);
  assert.match(a, /10\.0\.0\.1/);
  assert.match(a, /Connected/);
  assert.match(a, /Shared token/);
  assert.match(a, /1\.2\.3/);
  assert.match(a, /env=prod/);
  assert.deepEqual(rowFor('edge-a').findAll('.label-chip').map((c) => c.text()), ['env=prod', 'gpu']);
  assert.ok(rowFor('edge-a').find('.policy-pill.deny').exists());
  assert.ok(rowFor('edge-a').find('.policy-pill.allow').exists());

  const b = rowFor('edge-b').text();
  assert.match(b, /Offline/);
  assert.match(b, /Maintenance/);
  assert.match(b, /Per-node token/);
  assert.match(b, /legacy/);
  assert.match(b, /Never/);
  assert.ok(rowFor('edge-b').classes().includes('row-maintenance'));
  assert.ok(rowBtn('edge-b', 'End maint.'));
  assert.ok(rowBtn('edge-b', 'Remove'), 'offline nodes can be removed');
  assert.equal(rowBtn('edge-a', 'Remove'), undefined, 'connected nodes cannot be removed');
  assert.match(api.callsTo('GET', '/api/admin/nodes')[0].headers.authorization, /^Bearer /);
});

test('renders enrolment tokens and the empty tokens state', async () => {
  await open();
  assert.equal(tokenRows().length, 2);
  assert.match(tokenRows()[0].text(), /edge-a.*lh_abc\.\.\..*active.*In use.*rack 4.*by root/);
  assert.match(tokenRows()[1].text(), /revoked/);
  assert.equal(tokenRows()[0].find('button').text(), 'Revoke');
  assert.equal(tokenRows()[1].find('button').text(), 'Delete');

  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/admin/nodes/tokens': { body: [] } });
  assert.match(text(wrapper), /No per-node enrolment tokens issued yet\./);
});

test('posture findings are shown with their own titles and affected nodes', async () => {
  await open({
    'GET /api/admin/nodes/posture': {
      body: { findings: [{ code: 'shared_token_in_use', severity: 'warn', message: 'Rotate it', nodes: ['edge-a'] }, { code: 'older_spokes', severity: 'info', message: 'Upgrade' }, { code: 'mystery', severity: 'info', message: 'x' }] },
    },
  });
  const banners = wrapper.findAll('.posture-banner');
  assert.equal(banners.length, 3);
  assert.ok(banners[0].classes().includes('warn'));
  assert.match(banners[0].text(), /Shared HUB_TOKEN in use.*Rotate it.*edge-a/);
  assert.match(banners[1].text(), /Older spokes connected/);
  assert.match(banners[2].text(), /Fleet security notice/);
});

test('a loading row is shown first; load errors show the server message; tokens/posture failures are tolerated', async () => {
  const g = gate();
  await open({ 'GET /api/admin/nodes': () => g.hold({ body: [edgeA] }) }, { settle: 2 });
  assert.match(text(wrapper), /Loading topology\.\.\./);
  g.release();
  await flush();
  assert.equal(nodeRows().length, 1);

  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/admin/nodes': { status: 403, body: { error: 'Hub administrators only' } } });
  assert.match(wrapper.find('[role="alert"]').text(), /Hub administrators only/);
  assert.match(text(wrapper), /No nodes match the current filter\./);

  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/admin/nodes': { networkError: true } });
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to fetch/);

  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/admin/nodes/tokens': { status: 500, body: {} }, 'GET /api/admin/nodes/posture': { status: 500, body: {} } });
  assert.equal(nodeRows().length, 3);
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('filters: search, status pills, label input, label chips and Clear filters', async () => {
  await open();
  const search = wrapper.find('input[aria-label="Search nodes"]');
  await search.setValue('10.0.0.1');
  assert.deepEqual(nodeRows().map((r) => r.text().includes('edge-a')), [true]);
  await search.setValue('');

  const pill = (label) => wrapper.findAll('.status-pill').find((p) => p.text() === label);
  await pill('Offline').trigger('click');
  assert.equal(nodeRows().length, 1);
  assert.match(nodeRows()[0].text(), /edge-b/);
  await pill('Maintenance').trigger('click');
  assert.equal(nodeRows().length, 1);
  await pill('Connected').trigger('click');
  assert.equal(nodeRows().length, 2);
  assert.ok(findButton(wrapper, 'Clear filters'));
  await findButton(wrapper, 'Clear filters').trigger('click');
  assert.equal(nodeRows().length, 3);
  assert.equal(findButton(wrapper, 'Clear filters'), undefined);

  await wrapper.find('input[aria-label="Filter by label"]').setValue('env=prod');
  assert.equal(nodeRows().length, 1);
  await wrapper.find('input[aria-label="Filter by label"]').setValue('');

  const chip = () => wrapper.find('.label-quick-bar').findAll('.label-chip').find((c) => c.text() === 'env=dev');
  await chip().trigger('click');
  assert.equal(nodeRows().length, 1);
  assert.ok(chip().classes().includes('active'));
  await chip().trigger('click');
  assert.equal(nodeRows().length, 3, 'clicking the active chip clears it');

  await wrapper.find('tbody .label-chip.small').trigger('click');
  assert.ok(nodeRows().length < 3);
  await search.setValue('no-such-node');
  assert.match(text(wrapper), /No nodes match the current filter\./);
});

const nameInput = () => dialogEl().querySelector('input[placeholder^="e.g. edge"]');
const noteInput = () => dialogEl().querySelector('input[placeholder^="e.g. Hetzner"]');

test('Enrol: validation errors for empty, malformed, reserved names and long notes', async () => {
  await open();
  await findButton(wrapper, /Enrol a node/).trigger('click');
  assert.ok(dialogEl());
  const form = () => dialogEl().querySelector('form');
  const error = () => dialogEl().querySelector('[role="alert"]')?.textContent;

  submitEl(form());
  await flush();
  assert.match(error(), /Node name is required\./);

  setEl(nameInput(), 'bad name!');
  await flush();
  submitEl(form());
  await flush();
  assert.match(error(), /Node name must be 1-63 characters/);

  setEl(nameInput(), 'hub-1');
  await flush();
  submitEl(form());
  await flush();
  assert.match(error(), /reserved for the hub/);

  setEl(nameInput(), 'edge-z');
  setEl(noteInput(), 'n'.repeat(201));
  await flush();
  submitEl(form());
  await flush();
  assert.match(error(), /Note must be at most 200 characters\./);
  assert.equal(nodeCalls('POST', '/api/admin/nodes/tokens').length, 0, 'nothing is sent while invalid');
});

test('Enrol: success shows the one-time token, snippets and cannot be dismissed accidentally', async () => {
  await open({ 'POST /api/admin/nodes/tokens': { status: 201, body: { node_name: 'edge-z', token: 'lh_SECRET', id: 9 } } });
  await findButton(wrapper, /Enrol a node/).trigger('click');
  setEl(nameInput(), '  edge-z ');
  setEl(noteInput(), ' rack 9 ');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  const [post] = nodeCalls('POST', '/api/admin/nodes/tokens');
  assert.deepEqual(post.json, { node_name: 'edge-z', note: 'rack 9' });
  assert.equal(toast().title, 'Enrolment token issued');
  assert.match(dialogEl().textContent, /Copy this token now/);
  assert.match(dialogEl().querySelector('.token-box code').textContent, /lh_SECRET/);
  assert.match(dialogEl().querySelector('pre').textContent, /docker run -d/);
  assert.match(dialogEl().querySelector('pre').textContent, /HUB_TOKEN='lh_SECRET'/);
  assert.match(dialogEl().querySelector('pre').textContent, /HUB_URL='http:\/\/localhost:8000'/);
  assert.match(dialogEl().textContent, /HUB_ALLOW_INSECURE_WS=true/, 'plain http hubs are flagged');
  assert.equal(api.callsTo('GET', '/api/admin/nodes').length, 2, 'the list is refreshed');

  [...dialogEl().querySelectorAll('.snippet-tabs button')].find((b) => b.textContent.includes('compose')).click();
  await flush();
  assert.match(dialogEl().querySelector('pre').textContent, /services:\s+lighthouse-spoke:/);
  setEl(dialogEl().querySelector('input[placeholder="https://hub.example.com"]'), 'https://hub.example.org/');
  await flush();
  assert.match(dialogEl().querySelector('pre').textContent, /HUB_URL: "?https:\/\/hub\.example\.org"?/);
  assert.doesNotMatch(dialogEl().textContent, /HUB_ALLOW_INSECURE_WS=true/);

  pressKey('Escape');
  document.body.querySelector('.modal-overlay').click();
  await flush();
  assert.ok(dialogEl(), 'the token dialog only closes through Done');
  bodyButton('Done').click();
  await flush();
  assert.equal(dialogEl(), null);
});

test('Enrol: copy buttons use the clipboard and report failures', async () => {
  const copied = [];
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (v) => { copied.push(v); } } });
  try {
    await open({ 'POST /api/admin/nodes/tokens': { body: { node_name: 'edge-z', token: 'lh_SECRET' } } });
    await findButton(wrapper, /Enrol a node/).trigger('click');
    setEl(nameInput(), 'edge-z');
    await flush();
    submitEl(dialogEl().querySelector('form'));
    await flush();
    dialogEl().querySelector('.token-box button').click();
    await flush();
    assert.deepEqual(copied, ['lh_SECRET']);
    assert.equal(toast().title, 'Copied');
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied'); } } });
    dialogEl().querySelector('.copy-snippet-btn').click();
    await flush();
    assert.equal(toast().title, 'Copy failed');
    assert.equal(toast().type, 'warning');
  } finally {
    delete navigator.clipboard;
  }
});

test('Enrol: server rejection (409) and network failure are shown inline and the form is kept', async () => {
  await open({ 'POST /api/admin/nodes/tokens': { status: 409, body: { error: 'A token for edge-z already exists' } } });
  await findButton(wrapper, /Enrol a node/).trigger('click');
  setEl(nameInput(), 'edge-z');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /already exists/);
  assert.equal(nameInput().value, 'edge-z');

  api.restore();
  api = mockApi(routes({ 'POST /api/admin/nodes/tokens': { networkError: true } }));
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /The server could not be reached/);
  assert.equal(dialogEl().querySelector('button[type="submit"]').disabled, false);
});

test('Enrol: submitting is guarded and the dialog cannot be closed while issuing', async () => {
  const g = gate();
  await open({ 'POST /api/admin/nodes/tokens': () => g.hold({ body: { node_name: 'edge-z', token: 't' } }) });
  await findButton(wrapper, /Enrol a node/).trigger('click');
  setEl(nameInput(), 'edge-z');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  submitEl(dialogEl().querySelector('form'));
  await flush(2);
  assert.equal(nodeCalls('POST', '/api/admin/nodes/tokens').length, 1);
  assert.match(bodyButton(/Issuing/).textContent, /Issuing\.\.\./);
  assert.equal(bodyButton(/Issuing/).disabled, true);
  assert.equal(bodyButton('Cancel').disabled, true);
  pressKey('Escape');
  await flush();
  assert.ok(dialogEl());
  g.release();
  await flush();
  assert.match(dialogEl().textContent, /Copy this token now/);
});

test('Enrol: Cancel, Escape and the backdrop close the form before a token exists', async () => {
  await open();
  for (const dismiss of [() => bodyButton('Cancel').click(), () => pressKey('Escape'), () => document.body.querySelector('.modal-overlay').click()]) {
    await findButton(wrapper, /Enrol a node/).trigger('click');
    assert.ok(dialogEl());
    dismiss();
    await flush();
    assert.equal(dialogEl(), null);
  }
  assert.equal(nodeCalls('POST', '/api/admin/nodes/tokens').length, 0);
  await findButton(wrapper, /Issue token/).trigger('click');
  assert.ok(dialogEl(), 'the tokens panel button opens the same dialog');
});

test('Edit: pre-fills the form and PUTs the parsed labels', async () => {
  await open({ 'PUT /api/admin/nodes/:id': { body: {} } });
  await rowBtn('edge-a', 'Edit').trigger('click');
  assert.match(dialogEl().textContent, /Edit node edge-a/);
  const [display, labels] = dialogEl().querySelectorAll('input[type="text"]');
  assert.equal(display.value, 'Edge A');
  assert.equal(labels.value, 'env=prod, gpu');
  setEl(display, '  Renamed ');
  setEl(labels, 'env=staging, region=eu-1');
  setEl(dialogEl().querySelector('input[type="checkbox"]'), true);
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  const [put] = nodeCalls('PUT', '/api/admin/nodes/edge-a');
  assert.equal(put.headers['content-type'], 'application/json');
  assert.deepEqual(put.json, { display_name: 'Renamed', labels: { env: 'staging', region: 'eu-1' }, maintenance: true });
  assert.equal(toast().title, 'Node updated');
  assert.equal(dialogEl(), null);
  assert.equal(api.callsTo('GET', '/api/admin/nodes').length, 2);
});

test('Edit: validation errors for display name and labels block the request', async () => {
  await open({ 'PUT /api/admin/nodes/:id': { body: {} } });
  await rowBtn('edge-a', 'Edit').trigger('click');
  const [display, labels] = dialogEl().querySelectorAll('input[type="text"]');
  setEl(display, 'x'.repeat(65));
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Display name must be at most 64 characters\./);
  setEl(display, 'ok');
  setEl(labels, 'bad key=1');
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Label key "bad key" must be 1-40 characters/);
  setEl(labels, Array.from({ length: 60 }, (_, i) => `k${i}=v`).join(','));
  await flush();
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /At most \d+ labels are allowed\./);
  assert.equal(nodeCalls('PUT', '/api/admin/nodes/edge-a').length, 0);
});

test('Edit: server errors and network failures are shown inline; double submit is prevented', async () => {
  const g = gate();
  await open({ 'PUT /api/admin/nodes/:id': () => g.hold({ status: 403, body: { error: 'Not allowed to edit nodes' } }) });
  await rowBtn('edge-a', 'Edit').trigger('click');
  submitEl(dialogEl().querySelector('form'));
  submitEl(dialogEl().querySelector('form'));
  await flush(2);
  assert.equal(nodeCalls('PUT', '/api/admin/nodes/edge-a').length, 1);
  assert.match(bodyButton(/Saving/).textContent, /Saving\.\.\./);
  pressKey('Escape');
  await flush();
  assert.ok(dialogEl(), 'cannot be closed while saving');
  g.release();
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /Not allowed to edit nodes/);

  api.restore();
  api = mockApi(routes({ 'PUT /api/admin/nodes/:id': { networkError: true } }));
  submitEl(dialogEl().querySelector('form'));
  await flush();
  assert.match(dialogEl().querySelector('[role="alert"]').textContent, /The server could not be reached/);
  pressKey('Escape');
  await flush();
  assert.equal(dialogEl(), null);
});

test('maintenance toggle sends the opposite state, disables the row while busy and refreshes', async () => {
  const g = gate();
  await open({ 'PUT /api/admin/nodes/:id': () => g.hold({ body: {} }) });
  await rowBtn('edge-a', 'Maintenance').trigger('click');
  await rowBtn('edge-a', 'Maintenance').trigger('click');
  await flush(2);
  assert.deepEqual(nodeCalls('PUT', '/api/admin/nodes/edge-a').map((c) => c.json), [{ maintenance: true }]);
  assert.ok(rowFor('edge-a').findAll('button').filter((b) => !b.classes().includes('label-chip')).every((b) => b.attributes('disabled') !== undefined));
  g.release();
  await flush();
  assert.equal(toast().title, 'Maintenance enabled');
  assert.equal(api.callsTo('GET', '/api/admin/nodes').length, 2);

  await rowBtn('edge-b', 'End maint.').trigger('click');
  await flush();
  assert.deepEqual(nodeCalls('PUT', '/api/admin/nodes/edge-b').map((c) => c.json), [{ maintenance: false }]);
  assert.equal(toast().title, 'Maintenance disabled');
});

test('maintenance toggle failures are toasted', async () => {
  await open({ 'PUT /api/admin/nodes/:id': { status: 403, body: { error: 'Nope' } } });
  await rowBtn('edge-a', 'Maintenance').trigger('click');
  await flush();
  assert.equal(toast().title, 'Update failed');
  assert.equal(toast().message, 'Nope');
  api.restore();
  api = mockApi(routes({ 'PUT /api/admin/nodes/:id': { networkError: true } }));
  await rowBtn('edge-a', 'Maintenance').trigger('click');
  await flush();
  assert.equal(toast().message, 'The server could not be reached.');
});

test('removing an offline node asks first; cancelling sends nothing; confirming DELETEs', async () => {
  await open({ 'DELETE /api/admin/nodes/:id': { body: {} } });
  await rowBtn('edge-b', 'Remove').trigger('click');
  await tick();
  assert.equal(confirmState.open, true);
  assert.equal(confirmState.variant, 'danger');
  assert.match(confirmState.message, /Remove offline node edge-b/);
  resolveConfirm(false);
  await flush();
  assert.equal(nodeCalls('DELETE', '/api/admin/nodes/edge-b').length, 0);

  await rowBtn('edge-b', 'Remove').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(nodeCalls('DELETE', '/api/admin/nodes/edge-b').length, 1);
  assert.equal(toast().title, 'Node removed');
  assert.equal(api.callsTo('GET', '/api/admin/nodes').length, 2);
});

test('node removal failures are toasted', async () => {
  await open({ 'DELETE /api/admin/nodes/:id': { status: 409, body: { error: 'Node is still connected' } } });
  await rowBtn('edge-b', 'Remove').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(toast().title, 'Remove failed');
  assert.equal(toast().message, 'Node is still connected');

  api.restore();
  api = mockApi(routes({ 'DELETE /api/admin/nodes/:id': { networkError: true } }));
  await rowBtn('edge-b', 'Remove').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(toast().message, 'The server could not be reached.');
});

test('revoking a token asks for confirmation naming the node and sends DELETE', async () => {
  await open({ 'DELETE /api/admin/nodes/tokens/:id': { body: { status: 'revoked' } } });
  await tokenRows()[0].find('button').trigger('click');
  await tick();
  assert.equal(confirmState.title, 'Revoke token');
  assert.match(confirmState.message, /Revoke the enrolment token for edge-a\?/);
  resolveConfirm(false);
  await flush();
  assert.equal(nodeCalls('DELETE', '/api/admin/nodes/tokens/7').length, 0);

  await tokenRows()[0].find('button').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(nodeCalls('DELETE', '/api/admin/nodes/tokens/7').length, 1);
  assert.equal(toast().title, 'Token revoked');
});

test('deleting a revoked token uses the delete wording and reports removal', async () => {
  await open({ 'DELETE /api/admin/nodes/tokens/:id': { body: { status: 'removed' } } });
  await tokenRows()[1].find('button').trigger('click');
  await tick();
  assert.equal(confirmState.title, 'Delete token');
  assert.match(confirmState.message, /Delete the revoked token for edge-b\?/);
  resolveConfirm(true);
  await flush();
  assert.equal(toast().title, 'Token removed');
});

test('token update failures are toasted and re-enable the button', async () => {
  await open({ 'DELETE /api/admin/nodes/tokens/:id': { status: 403, body: { error: 'Tokens are locked' } } });
  await tokenRows()[0].find('button').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(toast().title, 'Token update failed');
  assert.equal(toast().message, 'Tokens are locked');
  assert.equal(tokenRows()[0].find('button').attributes('disabled'), undefined);

  api.restore();
  api = mockApi(routes({ 'DELETE /api/admin/nodes/tokens/:id': { networkError: true } }));
  await tokenRows()[0].find('button').trigger('click');
  await tick();
  resolveConfirm(true);
  await flush();
  assert.equal(toast().message, 'The server could not be reached.');
});

test('Refresh reloads; the 10s background refresh keeps rows, skips hidden tabs and stops on unmount', async (context) => {
  context.mock.timers.enable({ apis: ['setInterval'] });
  await open();
  const nodeFetches = () => api.callsTo('GET', '/api/admin/nodes').length;
  assert.equal(nodeFetches(), 1);
  await findButton(wrapper, 'Refresh').trigger('click');
  await flush();
  assert.equal(nodeFetches(), 2);

  context.mock.timers.tick(10000);
  assert.equal(nodeRows().length, 3, 'rows stay on screen during a silent refresh');
  assert.equal(wrapper.find('.loading-row').exists(), false);
  await flush();
  assert.equal(nodeFetches(), 3);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  try {
    context.mock.timers.tick(10000);
    await flush();
    assert.equal(nodeFetches(), 3);
  } finally {
    delete document.hidden;
  }

  wrapper.unmount();
  wrapper = null;
  context.mock.timers.tick(60000);
  await flush();
  assert.equal(nodeFetches(), 3);
});

test('Refresh is disabled while the first load is running', async () => {
  const g = gate();
  await open({ 'GET /api/admin/nodes': () => g.hold({ body: [] }) }, { settle: 2 });
  assert.notEqual(findButton(wrapper, 'Refresh').attributes('disabled'), undefined);
  g.release();
  await flush();
  assert.equal(findButton(wrapper, 'Refresh').attributes('disabled'), undefined);
});

test('an older refresh cannot overwrite a newer one, and nothing is applied after unmount', async () => {
  const slow = gate();
  let call = 0;
  await open({
    'GET /api/admin/nodes': () => {
      call += 1;
      return call === 2 ? slow.hold({ body: [{ ...edgeA, id: 'stale-node' }] }) : { body: [edgeA] };
    },
  });
  await findButton(wrapper, 'Refresh').trigger('click');
  await tick();
  const again = findButton(wrapper, 'Refresh').element;
  again.disabled = false; // the button is disabled while loading; force a second request
  again.click();
  await flush();
  slow.release();
  await flush();
  assert.doesNotMatch(text(wrapper), /stale-node/);

  const late = gate();
  wrapper.unmount();
  api.restore();
  await open({ 'GET /api/admin/nodes': () => late.hold({ body: [edgeA] }) }, { settle: 3 });
  wrapper.unmount();
  wrapper = null;
  late.release();
  await flush();
  assert.equal(document.body.querySelectorAll('.nodes-table').length, 0);
});
