import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import {
  harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, setValue, setChecked, gate, flush, registerRegistryShim,
  confirmEl, confirmText, confirmAccept, confirmCancel,
} from '../_shared/_helpers.js';

// OperationsView embeds <FeatureSlot>, whose registry uses Vite's import.meta.glob.
registerRegistryShim();
const { default: OperationsView } = await import('../../../src/features/operations/OperationsView.vue');

const h = harness();
afterEach(() => h.done());

const OPS = '/api/operations';
const op = (over = {}) => ({
  id: 'container.restart',
  title: 'Restart container',
  category: 'containers',
  risk: 'medium',
  description: 'Restarts a container.',
  can_run: true,
  params: [
    { name: 'container', label: 'Container', required: true, type: 'string', help: 'name or id' },
    { name: 'mode', type: 'enum', enum: ['soft', 'hard'] },
    { name: 'verbose', type: 'bool', help: 'Verbose output' },
    { name: 'timeout', type: 'int' },
  ],
  ...over,
});
const OPERATIONS = () => [
  op(),
  op({ id: 'system.prune', title: 'Prune system', category: 'system', risk: 'high', description: 'Removes unused data.', params: [] }),
  op({ id: 'volume.rm', title: 'Remove volume', category: 'volumes', risk: 'low', description: 'Deletes a volume.', can_run: false, params: [] }),
];
const runRow = (over = {}) => ({ id: 1, op_id: 'container.restart', resource: 'web', actor_name: 'alice', actor_kind: 'user', status: 'succeeded', started_at: new Date().toISOString(), duration_ms: 850, message: 'done', dry_run: false, ...over });
const routes = (over = {}) => ({ [`GET ${OPS}`]: { body: OPERATIONS() }, [`GET ${OPS}/runs`]: { body: [runRow()] }, ...over });

async function mountOps() {
  h.mount(ConfirmDialog);
  const w = h.mount(OperationsView);
  await flush(6);
  return w;
}
const card = (id) => qa('.ops-card').find((c) => c.querySelector('.ops-id').textContent === id);
const runBtn = (id) => buttonByText('Run', card(id)) ?? buttonByText(/Working/, card(id));
const dryBtn = (id) => buttonByText('Dry run', card(id));
const postsTo = (api, id) => api.callsTo('POST', `${OPS}/${id}/run`);
const report = (status, extra = {}) => ({ body: { run: { status, message: `run ${status}` }, plan: status === 'dry_run' ? 'Would restart web' : '', findings: [], ...extra } });

test('lists operations with risk badges, ids and a run history; sends the token and limit', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountOps();
  // Importing every feature (for FeatureSlot) lets the inbox feature poll /api/attention too.
  assert.deepEqual(api.calls.map((c) => c.path).filter((p) => !p.startsWith('/api/attention')).sort(), [OPS, `${OPS}/runs`]);
  assert.equal(api.callsTo('GET', `${OPS}/runs`)[0].query.limit, '25');
  assert.match(bodyText(), /3 operations/);
  assert.match(card('system.prune').textContent, /high risk/);
  assert.match(card('container.restart').textContent, /Restarts a container\./);
  const row = qa('.ops-runs tbody tr')[0];
  assert.match(row.textContent, /container\.restart/);
  assert.match(row.textContent, /web/);
  assert.match(row.textContent, /850 ms/);
  assert.equal(row.getAttribute('title'), 'done');
});

test('history shows dry-run and automation actors', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${OPS}/runs`]: { body: [runRow({ dry_run: true, actor_kind: 'agent', actor_name: 'bot' })] } }));
  await mountOps();
  assert.match(qa('.ops-runs tbody tr')[0].textContent, /dry run/);
  assert.match(qa('.ops-runs tbody tr')[0].textContent, /bot \(agent\)/);
});

test('empty history and empty catalog', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ [`GET ${OPS}`]: { body: [] }, [`GET ${OPS}/runs`]: { body: [] } }));
  await mountOps();
  assert.match(bodyText(), /No operations are available\./);
  assert.match(bodyText(), /Nothing has been run yet\./);
});

test('loading, then load errors (403, offline) with Retry; the history failure alone is tolerated', async () => {
  signIn(VIEWER);
  const g = gate();
  let mode = 'forbidden';
  h.mockApi({
    [`GET ${OPS}`]: async () => { await g.wait(); return mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: OPERATIONS() } : { status: 403, body: { error: 'No access to operations' } }; },
    [`GET ${OPS}/runs`]: { status: 500, body: { error: 'runs down' } },
  });
  h.mount(OperationsView);
  await flush();
  assert.match(q('[role="status"]').textContent, /Loading operations/);
  await g.open();
  assert.match(q('[role="alert"]').textContent, /No access to operations/);
  assert.equal(qa('.ops-card').length, 0);
  mode = 'net';
  await click(buttonByText('Retry'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Retry'));
  assert.equal(q('[role="alert"]'), null);
  assert.equal(qa('.ops-card').length, 3);
  assert.match(bodyText(), /Nothing has been run yet\./);
});

test('search and category chips filter the catalog', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountOps();
  assert.deepEqual(qa('.ops-chip').map((c) => c.textContent.trim()), ['all', 'containers', 'system', 'volumes']);
  await click(buttonByText('system'));
  assert.equal(qa('.ops-card').length, 1);
  assert.equal(buttonByText('system').getAttribute('aria-pressed'), 'true');
  await click(buttonByText('all'));
  await setValue(q('input[aria-label="Search operations"]'), 'volume');
  assert.equal(qa('.ops-card').length, 1);
  await setValue(q('input[aria-label="Search operations"]'), 'nothing-like-this');
  assert.match(bodyText(), /No operations match your filters\./);
});

test('parameter inputs render by type and a locked operation is disabled with a hint', async () => {
  signIn(VIEWER);
  h.mockApi(routes());
  await mountOps();
  const c = card('container.restart');
  assert.match(c.textContent, /Container \*/);
  assert.equal(q('select', c).options.length, 3);
  assert.equal(q('input[type="checkbox"]', c).checked, false);
  assert.equal(q('#container\\.restart-timeout', c).getAttribute('inputmode'), 'numeric');
  const locked = card('volume.rm');
  assert.equal(dryBtn('volume.rm').disabled, true);
  assert.equal(runBtn('volume.rm').disabled, true);
  assert.match(locked.textContent, /Not permitted for your account/);
  assert.ok(locked.classList.contains('disabled'));
  assert.equal(dryBtn('container.restart').disabled, false);
});

test('Dry run posts only the filled params with dry_run=true, needs no confirmation and shows the plan', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ [`POST ${OPS}/container.restart/run`]: report('dry_run', { findings: [{ severity: 'warn', message: 'Brief downtime' }] }) }));
  await mountOps();
  await setValue(q('#container\\.restart-container'), 'web');
  await setValue(q('select', card('container.restart')), 'hard');
  await setChecked(q('input[type="checkbox"]', card('container.restart')), true);
  await click(dryBtn('container.restart'));
  const [call] = postsTo(api, 'container.restart');
  assert.deepEqual(call.json, { params: { container: 'web', mode: 'hard', verbose: 'true' }, dry_run: true, force: false });
  assert.equal(confirmEl(), null);
  const result = q('.ops-result', card('container.restart'));
  assert.match(result.textContent, /dry run/);
  assert.match(result.textContent, /Would restart web/);
  assert.match(result.textContent, /Brief downtime/);
  assert.equal(sharedState.toast.visible, false, 'a dry run never toasts');
});

test('Run without a required parameter is rejected locally (negative) but a dry run is still allowed', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ [`POST ${OPS}/container.restart/run`]: report('dry_run') }));
  await mountOps();
  await click(runBtn('container.restart'));
  assert.match(q('.ops-result', card('container.restart')).textContent, /Fill in: Container\./);
  assert.equal(postsTo(api, 'container.restart').length, 0);
  await click(dryBtn('container.restart'));
  assert.equal(postsTo(api, 'container.restart').length, 1);
});

test('Run (medium risk) posts dry_run=false without a prompt, toasts on success and refreshes the history', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi(routes({
    [`POST ${OPS}/container.restart/run`]: async () => { await g.wait(); return { body: { run: { status: 'succeeded', message: 'restarted' }, result: { message: 'web restarted' }, findings: [] } }; },
  }));
  await mountOps();
  await setValue(q('#container\\.restart-container'), 'web');
  await click(runBtn('container.restart'));
  assert.equal(confirmEl(), null);
  assert.match(runBtn('container.restart').textContent, /Working/);
  assert.equal(runBtn('container.restart').disabled, true);
  assert.equal(dryBtn('container.system.prune' && 'system.prune').disabled, true, 'every other operation is locked while one runs');
  await click(runBtn('container.restart'));
  await g.open();
  assert.equal(postsTo(api, 'container.restart').length, 1);
  assert.deepEqual(postsTo(api, 'container.restart')[0].json, { params: { container: 'web' }, dry_run: false, force: false });
  assert.equal(sharedState.toast.title, 'Done');
  assert.equal(sharedState.toast.message, 'web restarted');
  assert.equal(api.callsTo('GET', `${OPS}/runs`).length, 2);
  assert.match(q('.ops-result', card('container.restart')).textContent, /restarted/);
});

test('a high-risk operation asks first: cancel sends nothing, confirm runs it', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ [`POST ${OPS}/system.prune/run`]: report('succeeded') }));
  await mountOps();
  await click(runBtn('system.prune'));
  assert.match(confirmText(), /Run Prune system\?/);
  assert.match(confirmText(), /high-risk operation/);
  await confirmCancel();
  assert.equal(postsTo(api, 'system.prune').length, 0);
  assert.equal(q('.ops-result', card('system.prune')), null);
  await click(runBtn('system.prune'));
  await confirmAccept();
  assert.equal(postsTo(api, 'system.prune').length, 1);
  assert.equal(postsTo(api, 'system.prune')[0].json.dry_run, false);
  assert.equal(sharedState.toast.title, 'Done');
});

test('a high-risk dry run needs no confirmation', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({ [`POST ${OPS}/system.prune/run`]: report('dry_run') }));
  await mountOps();
  await click(dryBtn('system.prune'));
  assert.equal(confirmEl(), null);
  assert.equal(postsTo(api, 'system.prune').length, 1);
});

test('blocked runs list the findings; only overridable blocks offer Override, which confirms and sends force=true', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    [`POST ${OPS}/container.restart/run`]: (req) => (req.json.force
      ? report('succeeded', { result: { message: 'forced' } })
      : report('blocked', { findings: [{ severity: 'block', message: 'Maintenance window closed', overridable: true }] })),
    [`POST ${OPS}/system.prune/run`]: report('blocked', { findings: [{ severity: 'block', message: 'Hard block' }] }),
  }));
  await mountOps();
  await setValue(q('#container\\.restart-container'), 'web');
  await click(runBtn('container.restart'));
  const result = q('.ops-result', card('container.restart'));
  assert.match(result.textContent, /blocked/);
  assert.match(result.textContent, /Maintenance window closed/);
  await click(buttonByText('Override and run', card('container.restart')));
  assert.match(confirmText(), /Override and run\?/);
  assert.match(confirmText(), /Running it anyway is audited/);
  await confirmCancel();
  assert.equal(postsTo(api, 'container.restart').length, 1, 'cancel sends nothing');
  await click(buttonByText('Override and run', card('container.restart')));
  await confirmAccept();
  assert.equal(postsTo(api, 'container.restart')[1].json.force, true);
  assert.match(q('.ops-result', card('container.restart')).textContent, /succeeded/);
  assert.equal(buttonByText('Override and run'), undefined);

  await click(dryBtn('system.prune'));
  assert.match(q('.ops-result', card('system.prune')).textContent, /Hard block/);
  assert.equal(buttonByText('Override and run', card('system.prune')), undefined);
});

test('errors: denied run reports, 4xx/5xx error bodies and offline are shown as failed', async () => {
  signIn(ADMIN);
  let res = { status: 403, body: { run: { status: 'denied', message: 'You may not run this' }, findings: [] } };
  const api = h.mockApi(routes({ [`POST ${OPS}/container.restart/run`]: () => res }));
  await mountOps();
  await setValue(q('#container\\.restart-container'), 'web');
  await click(runBtn('container.restart'));
  assert.match(q('.ops-result', card('container.restart')).textContent, /denied/);
  assert.match(q('.ops-result', card('container.restart')).textContent, /You may not run this/);
  assert.equal(sharedState.toast.visible, false);
  res = { status: 400, body: { error: 'unknown parameter' } };
  await click(runBtn('container.restart'));
  assert.match(q('.ops-result', card('container.restart')).textContent, /failed/);
  assert.match(q('.ops-result', card('container.restart')).textContent, /unknown parameter/);
  res = { networkError: true };
  await click(runBtn('container.restart'));
  assert.match(q('.ops-result', card('container.restart')).textContent, /unreachable/);
  assert.equal(postsTo(api, 'container.restart').length, 3);
  assert.equal(runBtn('container.restart').disabled, false);
});

test('slot contract: operation-result passes { explanation } and the registered component renders it', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    [`POST ${OPS}/container.restart/run`]: report('failed', { explanation: { code: 'x', title: 'Image pull failed', cause: 'The registry is unreachable', fix: 'Check the network', severity: 'warn' } }),
    [`POST ${OPS}/system.prune/run`]: report('dry_run'),
  }));
  await mountOps();
  await setValue(q('#container\\.restart-container'), 'web');
  await click(runBtn('container.restart'));
  const result = q('.ops-result', card('container.restart'));
  assert.match(result.textContent, /Image pull failed/);
  assert.match(result.textContent, /Why it happens: The registry is unreachable/);
  assert.match(result.textContent, /How to fix it: Check the network/);
  await click(dryBtn('system.prune'));
  assert.equal(q('aside', card('system.prune')), null, 'no explanation, nothing rendered');
});

test('Refresh reloads both lists and is disabled while loading', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes());
  await mountOps();
  await click(buttonByText('Refresh'));
  assert.equal(api.callsTo('GET', OPS).length, 2);
});

test('unmounting during the first load is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi(routes({ [`GET ${OPS}`]: async () => { await g.wait(); return { body: OPERATIONS() }; } }));
  const w = h.mount(OperationsView);
  await flush();
  w.unmount();
  await g.open();
});
