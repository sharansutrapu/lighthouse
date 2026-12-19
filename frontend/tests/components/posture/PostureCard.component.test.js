import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import PostureCard from '../../../src/features/posture/PostureCard.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, gate, flush } from '../_shared/_helpers.js';

const h = harness();
const realSetTimeout = globalThis.setTimeout;
const realClearTimeout = globalThis.clearTimeout;
afterEach(async () => {
  globalThis.setTimeout = realSetTimeout;
  globalThis.clearTimeout = realClearTimeout;
  await h.done();
});

const finding = (over) => ({ id: 'f1', severity: 'high', title: 'Privileged', rule_id: 'CT-001', detail: 'runs with --privileged', remediation: 'drop it', ...over });
const FINDINGS = '/api/posture/findings';

async function mountCard(container, routes = []) {
  const res = await h.mountWithRouter(PostureCard, { props: { container } }, routes);
  await flush();
  return res;
}

test('queries open container findings by name (leading slash stripped, value encoded) and lists them by severity', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    [`GET ${FINDINGS}`]: { body: { findings: [finding({ id: 'a', severity: 'low', title: 'Low one' }), finding({ id: 'b', severity: 'critical', title: 'Crit one' }), finding({ id: 'c', severity: 'high', title: 'High one' })] } },
  });
  await mountCard({ name: '/my app', id: 'c1' });
  assert.equal(api.calls.length, 1);
  assert.deepEqual(api.calls[0].query, { category: 'container', status: 'open', limit: '50', subject: 'my app' });
  const titles = qa('.pst-card-item .pst-cell-title').map((e) => e.textContent);
  assert.match(titles[0], /Crit one/);
  assert.match(titles[2], /Low one/);
  assert.match(bodyText(), /1 critical/);
  assert.match(bodyText(), /1 high/);
  assert.match(bodyText(), /runs with --privileged/);
  assert.match(bodyText(), /drop it/);
  assert.equal(q('a.pst-btn-link').getAttribute('href'), '/posture?subject=my+app');
});

test('shows a loading state, then the empty message', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`GET ${FINDINGS}`]: async () => { await g.wait(); return { body: { findings: [] } }; } });
  await mountCard({ name: 'web' });
  assert.match(q('[role="status"]').textContent, /Checking this container/);
  await g.open();
  assert.match(bodyText(), /No open findings for this container\./);
  assert.equal(q('[role="status"]'), null);
});

test('errors (403, offline) show an alert and Try again recovers', async () => {
  signIn(ADMIN);
  let mode = 403;
  h.mockApi({ [`GET ${FINDINGS}`]: () => (mode === 'net' ? { networkError: true } : mode === 'ok' ? { body: { findings: [finding()] } } : { status: mode, body: { error: 'Forbidden' } }) });
  await mountCard({ name: 'web' });
  assert.match(q('[role="alert"]').textContent, /Could not load the findings: Forbidden/);
  mode = 'net';
  await click(buttonByText('Try again'));
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  mode = 'ok';
  await click(buttonByText('Try again'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /Privileged/);
});

test('remote containers are not evaluated and nothing is requested', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  await mountCard({ name: 'web', is_remote: true });
  assert.match(bodyText(), /Containers on remote nodes are not evaluated/);
  assert.equal(api.calls.length, 0);
  assert.equal(q('a.pst-btn-link'), null, 'no link into Posture for a remote container');
});

test('only five findings are listed with a "more" pointer', async () => {
  signIn(ADMIN);
  const many = Array.from({ length: 7 }, (_, i) => finding({ id: `f${i}`, title: `Finding ${i}` }));
  h.mockApi({ [`GET ${FINDINGS}`]: { body: { findings: many } } });
  await mountCard({ name: 'web' });
  assert.equal(qa('.pst-card-item').length, 5);
  assert.match(bodyText(), /and 2 more\./);
});

test('fix kinds: op button, internal router link, external https link, and unsafe/no fix', async () => {
  signIn(ADMIN);
  h.mockApi({
    [`GET ${FINDINGS}`]: {
      body: {
        findings: [
          finding({ id: 'op', title: 'Op', severity: 'critical', fix: { op_id: 'x.y', label: 'Run fix' } }),
          finding({ id: 'in', title: 'Internal', severity: 'high', fix: { url: '/settings/security', label: 'Go settings' } }),
          finding({ id: 'ext', title: 'External', severity: 'medium', fix: { url: 'https://example.com/doc', label: 'Read docs' } }),
          finding({ id: 'bad', title: 'Bad', severity: 'low', fix: { url: 'javascript:alert(1)', label: 'Evil' } }),
          finding({ id: 'none', title: 'None', severity: 'info' }),
        ],
      },
    },
  });
  await mountCard({ name: 'web' });
  assert.ok(buttonByText('Run fix'));
  const internal = qa('a').find((a) => a.textContent.trim() === 'Go settings');
  assert.equal(internal.getAttribute('href'), '/settings/security');
  const external = qa('a').find((a) => a.textContent.trim() === 'Read docs');
  assert.equal(external.getAttribute('href'), 'https://example.com/doc');
  assert.equal(external.getAttribute('target'), '_blank');
  assert.match(external.getAttribute('rel'), /noopener/);
  assert.doesNotMatch(bodyText(), /Evil/);
  assert.equal(qa('.pst-actions').filter((a) => a.children.length === 0).length, 2);
});

test('the fix dialog dry-runs, then applying toasts, reloads and schedules a re-check that unmount cancels', async () => {
  signIn(ADMIN);
  const timers = [];
  const cleared = [];
  globalThis.setTimeout = (fn, ms, ...rest) => {
    if (ms === 5000) {
      timers.push({ fn, ms });
      return timers.length;
    }
    return realSetTimeout(fn, ms, ...rest);
  };
  globalThis.clearTimeout = (id) => { cleared.push(id); return realClearTimeout(id); };

  let runs = 0;
  const api = h.mockApi({
    [`GET ${FINDINGS}`]: { body: { findings: [finding({ fix: { op_id: 'x.y', label: 'Run fix', params: { container: 'web' } } })] } },
    'POST /api/operations/x.y/run': (req) => (req.json.dry_run ? { body: { run: { status: 'dry_run' }, plan: 'plan' } } : (runs++, { body: { run: { status: 'succeeded' }, result: { message: 'Hardened web' } } })),
  });
  const { wrapper } = await mountCard({ name: 'web' });
  await click(buttonByText('Run fix'));
  assert.ok(q('[role="dialog"]'));
  assert.equal(api.callsTo('POST', '/api/operations/x.y/run').length, 1);
  await click(buttonByText('Apply fix'));
  assert.equal(runs, 1);
  assert.equal(q('[role="dialog"]'), null, 'dialog closes after a successful fix');
  assert.equal(sharedState.toast.title, 'Fix applied');
  assert.equal(sharedState.toast.message, 'Hardened web');
  assert.equal(api.callsTo('GET', FINDINGS).length, 2, 'findings reload straight away');
  assert.equal(timers.length, 1, 'and again in five seconds');

  timers[0].fn();
  await flush();
  assert.equal(api.callsTo('GET', FINDINGS).length, 3);

  wrapper.unmount();
  assert.ok(cleared.includes(1), 'the pending re-check is cancelled on unmount');
});

test('Cancel in the fix dialog sends no apply request', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    [`GET ${FINDINGS}`]: { body: { findings: [finding({ fix: { op_id: 'x.y', label: 'Run fix' } })] } },
    'POST /api/operations/x.y/run': { body: { run: { status: 'dry_run' } } },
  });
  await mountCard({ name: 'web' });
  await click(buttonByText('Run fix'));
  await click(buttonByText('Cancel'));
  assert.equal(q('[role="dialog"]'), null);
  assert.deepEqual(api.callsTo('POST', '/api/operations/x.y/run').map((c) => c.json.dry_run), [true]);
});

test('switching to another container reloads and drops the old findings', async () => {
  signIn(ADMIN);
  const api = h.mockApi({
    [`GET ${FINDINGS}`]: (req) => ({ body: { findings: req.query.subject === 'web' ? [finding({ title: 'Web finding' })] : [] } }),
  });
  const { wrapper } = await mountCard({ name: 'web', id: '1' });
  assert.match(bodyText(), /Web finding/);
  await wrapper.setProps({ container: { name: 'db', id: '2' } });
  await flush();
  assert.equal(api.calls.at(-1).query.subject, 'db');
  assert.doesNotMatch(bodyText(), /Web finding/);
  assert.match(bodyText(), /No open findings/);
});

test('a slow answer for the previous container never overwrites the current one', async () => {
  signIn(ADMIN);
  const slow = gate();
  h.mockApi({
    [`GET ${FINDINGS}`]: async (req) => {
      if (req.query.subject === 'web') await slow.wait();
      return { body: { findings: [finding({ title: `For ${req.query.subject}` })] } };
    },
  });
  const { wrapper } = await mountCard({ name: 'web', id: '1' });
  await wrapper.setProps({ container: { name: 'db', id: '2' } });
  await flush();
  assert.match(bodyText(), /For db/);
  await slow.open();
  assert.match(bodyText(), /For db/);
  assert.doesNotMatch(bodyText(), /For web/);
});

test('late responses after unmount are ignored', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({ [`GET ${FINDINGS}`]: async () => { await g.wait(); return { body: { findings: [finding()] } }; } });
  const { wrapper } = await mountCard({ name: 'web' });
  wrapper.unmount();
  await g.open();
  assert.equal(api.calls.length, 1);
});
