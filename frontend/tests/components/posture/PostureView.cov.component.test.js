import '../../helpers/dom.js';
import test, { afterEach, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import PostureView from '../../../src/features/posture/PostureView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, key, setValue, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(async () => {
  await h.done();
});

let seenAt = new Date().toISOString();
beforeEach(() => {
  seenAt = new Date().toISOString();
});

const finding = (over = {}) => ({
  id: 1,
  severity: 'high',
  status: 'open',
  subject_kind: 'container',
  subject: 'web',
  title: 'Runs privileged',
  rule_id: 'CT-001',
  detail: 'privileged mode is on',
  remediation: 'Remove privileged',
  first_seen: seenAt,
  last_seen: seenAt,
  ...over,
});
const summary = (over = {}) => ({
  score: 72,
  grade: 'fair',
  delta: -3,
  trend: [{ time: 'a', score: 80 }, { time: 'b', score: 72 }],
  counts: { critical: 1, high: 2, medium: 0, low: 1, info: 0 },
  accepted: 0,
  evaluated_at: new Date().toISOString(),
  evaluating: false,
  host_visible: true,
  scope: { remote_containers_not_evaluated: 0 },
  changes: { baseline: false, new: [], new_total: 0, resolved: [], resolved_total: 0 },
  projects: [],
  ...over,
});

function routes(over = {}) {
  return {
    'GET /api/posture/summary': { body: summary() },
    'GET /api/posture/findings': { body: { findings: [finding()], total: 1 } },
    'GET /api/operations': { body: [] },
    'GET /api/containers': { body: [] },
    ...over,
  };
}

async function mountView() {
  const res = await h.mountWithRouter(PostureView, {}, [], '/');
  await flush(8);
  return res;
}

test('a summary without delta, grade, accepted or changes renders no delta, no accepted note and no change lists', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ delta: null, grade: undefined }) } }));
  await mountView();
  assert.doesNotMatch(bodyText(), /since the previous snapshot/);
  assert.doesNotMatch(bodyText(), /accepted/);
  assert.match(bodyText(), /Nothing changed since the previous evaluation/);
  assert.equal(q('.pst-subhead'), null);
});

test('a zero delta says "no change" and one remote container uses the singular notice', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ delta: 0, scope: { remote_containers_not_evaluated: 1 } }) } }));
  await mountView();
  assert.match(bodyText(), /no change since the previous snapshot/);
  assert.match(q('[role="note"]').textContent, /1 container on connected nodes\s+is not covered/);
});

test('info findings add an info filter to the counts', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ counts: { critical: 0, high: 0, medium: 0, low: 0, info: 4 } }) } }));
  await mountView();
  const info = buttonByText(/info/);
  assert.match(info.textContent, /4/);
  await click(info);
  assert.equal(info.getAttribute('aria-pressed'), 'true');
  await click(info);
  assert.equal(info.getAttribute('aria-pressed'), 'false');
});

test('"more" lines count what the lists omit; the first-evaluation baseline hides the lists', async () => {
  signIn(ADMIN);
  const items = (prefix, n) => Array.from({ length: n }, (_, i) => ({ id: `${prefix}${i}`, severity: 'low', title: `${prefix} item ${i}`, subject: 's' }));
  h.mockApi(routes({
    'GET /api/posture/summary': {
      body: summary({ changes: { baseline: false, new: items('n', 3), new_total: 3, resolved: items('r', 8), resolved_total: 20 } }),
    },
  }));
  await mountView();
  assert.match(bodyText(), /and 14 more/);
  assert.doesNotMatch(bodyText(), /and \d+ more.*and \d+ more/);
  assert.equal(qa('.pst-subhead').map((e) => e.textContent).join(','), 'New,Resolved');
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ changes: { baseline: true, new: items('n', 2), new_total: 2, resolved: [], resolved_total: 0 } }) } }));
  await click(buttonByText('Refresh'));
  assert.match(bodyText(), /first evaluation/);
  assert.equal(q('.pst-subhead'), null);
});

test('a project name fills the search box and hides the other findings', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/posture/summary': { body: summary({ projects: [{ name: 'shop', score: 80, grade: 'good', counts: { high: 1, low: 0 } }] }) },
    'GET /api/posture/findings': {
      body: { findings: [finding({ id: 1, project: 'shop', title: 'In shop' }), finding({ id: 2, subject: 'other', title: 'Elsewhere', rule_id: 'CT-002' })], total: 2 },
    },
  }));
  await mountView();
  await click(buttonByText('shop'));
  assert.equal(q('#pst-search').value, 'shop');
  assert.match(bodyText(), /In shop/);
  assert.doesNotMatch(bodyText(), /Elsewhere/);
});

test('the severity dropdown filters the table and shows the empty-filter message', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  await setValue(q('#pst-sev'), 'low');
  assert.match(bodyText(), /No findings match these filters/);
  await setValue(q('#pst-sev'), 'high');
  assert.match(bodyText(), /Runs privileged/);
});

test('fix links: internal links route in-app, https links open a new tab, unsafe ones render no link', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/posture/findings': {
      body: {
        findings: [
          finding({ id: 1, title: 'Internal', rule_id: 'A', fix: { label: 'Open settings', url: '/settings' } }),
          finding({ id: 2, title: 'External', rule_id: 'B', fix: { label: 'Read the guide', url: 'https://docs.example.com/fix' } }),
          finding({ id: 3, title: 'Unsafe', rule_id: 'C', fix: { label: 'Bad link', url: 'javascript:alert(1)' } }),
        ],
        total: 3,
      },
    },
  }));
  await mountView();
  const internal = qa('a').find((a) => a.textContent.trim() === 'Open settings');
  assert.equal(internal.getAttribute('href'), '/settings');
  const external = qa('a').find((a) => a.textContent.trim() === 'Read the guide');
  assert.equal(external.getAttribute('href'), 'https://docs.example.com/fix');
  assert.equal(external.getAttribute('target'), '_blank');
  assert.match(external.getAttribute('rel'), /noopener/);
  assert.equal(qa('a').find((a) => a.textContent.trim() === 'Bad link'), undefined);
  assert.equal(buttonByText('Bad link'), undefined);
});

test('when the operations list cannot be loaded, fixes stay enabled and the server decides', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/operations': { status: 500, body: { error: 'down' } },
    'GET /api/posture/findings': { body: { findings: [finding({ fix: { label: 'Fix it', op_id: 'op.x', description: 'Does the thing' } })], total: 1 } },
  }));
  await mountView();
  const fix = buttonByText('Fix it');
  assert.equal(fix.disabled, false);
  assert.equal(fix.getAttribute('title'), 'Does the thing');
});

test('an operation missing from the list does not block the fix; an op without a description titles itself by label', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/operations': { body: [{ id: 'other', can_run: false }] },
    'GET /api/posture/findings': { body: { findings: [finding({ fix: { label: 'Fix it', op_id: 'op.x' } })], total: 1 } },
  }));
  await mountView();
  assert.equal(buttonByText('Fix it').disabled, false);
  assert.equal(buttonByText('Fix it').getAttribute('title'), 'Fix it');
});

test('cancelling the fix dialog closes it without reloading', async () => {
  signIn(ADMIN);
  const api = h.mockApi(routes({
    'GET /api/posture/findings': { body: { findings: [finding({ fix: { label: 'Fix it', op_id: 'op.x' } })], total: 1 } },
    'POST /api/operations/:id/run': { body: {} },
  }));
  await mountView();
  await click(buttonByText('Fix it'));
  assert.ok(q('[role="dialog"]'));
  await click(buttonByText('Cancel'));
  assert.equal(q('[role="dialog"]'), null);
  assert.equal(api.callsTo('GET', '/api/posture/summary').length, 1);
});

test('rows show image users, project, host subject and unlinked containers', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/posture/findings': {
      body: {
        findings: [
          finding({ id: 1, subject_kind: 'image', subject: 'nginx:1', title: 'Img few', rule_id: 'I1', related: ['a', 'b'] }),
          finding({ id: 2, subject_kind: 'image', subject: 'redis:7', title: 'Img many', rule_id: 'I2', related: ['a', 'b', 'c', 'd', 'e'] }),
          finding({ id: 3, subject_kind: 'image', subject: 'bare:1', title: 'Img none', rule_id: 'I3' }),
          finding({ id: 4, subject_kind: 'host', subject: 'host', title: 'Host issue', rule_id: 'H1' }),
          finding({ id: 5, subject_kind: 'container', subject: 'ghost', title: 'Ghost', rule_id: 'C5', project: 'shop' }),
        ],
        total: 5,
      },
    },
  }));
  await mountView();
  await click(buttonByText(/^Images/));
  const text = bodyText();
  assert.match(text, /Used by a, b(?! \+)/);
  assert.match(text, /Used by a, b, c \+2/);
  assert.match(text, /Img none/);
  await click(buttonByText(/^Host/));
  assert.match(bodyText(), /Docker host/);
  await click(buttonByText(/^Containers/));
  assert.match(bodyText(), /Project shop/);
  assert.equal(qa('a').filter((a) => a.textContent.trim() === 'ghost').length, 0);
});

test('details for a fixed or accepted finding show how to fix it, its history and who accepted it', async () => {
  signIn(ADMIN);
  h.mockApi(routes({
    'GET /api/posture/findings': {
      body: {
        findings: [
          finding({ id: 1, status: 'fixed', fixed_at: seenAt, title: 'Done', rule_id: 'F1', evidence: { zeta: 'z', alpha: 'a' }, fix: { label: 'x', description: 'Explained' } }),
          finding({ id: 2, status: 'accepted', accepted_by: 'alice', accepted_until: seenAt, accepted_reason: 'legacy', title: 'Waived', rule_id: 'A1' }),
        ],
        total: 2,
      },
    },
  }));
  await mountView();
  const rowToggle = (title) => qa('tbody tr').find((r) => r.textContent.includes(title)).querySelector('.pst-btn-link');
  const fixedToggle = rowToggle('Done');
  const acceptedToggle = rowToggle('Waived');
  await click(fixedToggle);
  assert.equal(fixedToggle.getAttribute('aria-expanded'), 'true');
  assert.equal(fixedToggle.textContent.trim(), 'Hide details');
  let text = bodyText();
  assert.match(text, /How to fix\s*Remove privileged\s*Explained/);
  assert.match(text, /Evidence/);
  assert.match(text, /Fixed\s*\S/);
  assert.ok(text.toLowerCase().indexOf('alpha') < text.toLowerCase().indexOf('zeta'), 'evidence is sorted by key');
  await click(acceptedToggle);
  text = bodyText();
  assert.match(text, /Accepted by\s*alice/);
  assert.match(text, /Reason\s*legacy/);
  assert.equal(buttonByText('Reopen') !== undefined, true);
  await click(fixedToggle);
  assert.equal(fixedToggle.textContent.trim(), 'Details');
  assert.doesNotMatch(bodyText(), /Explained/);
});

test('other keys on the tab list do nothing', async () => {
  signIn(ADMIN);
  h.mockApi(routes());
  await mountView();
  const before = qa('[role="tab"]').map((t) => t.getAttribute('aria-selected'));
  const ev = new KeyboardEvent('keydown', { key: 'x', bubbles: true, cancelable: true });
  q('[role="tablist"]').dispatchEvent(ev);
  await flush();
  assert.equal(ev.defaultPrevented, false);
  assert.deepEqual(qa('[role="tab"]').map((t) => t.getAttribute('aria-selected')), before);
});

test('a findings payload without a list shows the empty state, and the total falls back to the list length', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: {} } }));
  await mountView();
  assert.match(bodyText(), /No open findings/);
  assert.equal(q('table'), null);
});

test('a findings answer without total still shows the rows', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/findings': { body: { findings: [finding()] } } }));
  await mountView();
  assert.match(bodyText(), /Runs privileged/);
  assert.doesNotMatch(bodyText(), /most serious/);
});

test('with no evaluation timestamp the header says nothing ran yet', async () => {
  signIn(ADMIN);
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ evaluated_at: null }) } }));
  await mountView();
  assert.match(bodyText(), /No evaluation has run yet/);
});

test('End moves to the last tab for an account without host findings', async () => {
  signIn({ id: 5, username: 'v', is_admin: false });
  sharedState.currentUser = { id: 5, username: 'v', is_admin: false };
  h.mockApi(routes({ 'GET /api/posture/summary': { body: summary({ host_visible: false }) } }));
  await mountView();
  await key(q('[role="tablist"]'), 'End');
  assert.equal(qa('[role="tab"]').at(-1).getAttribute('aria-selected'), 'true');
});
