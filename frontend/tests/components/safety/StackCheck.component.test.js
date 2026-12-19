import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import StackCheck from '../../../src/features/safety/StackCheck.vue';
import { harness, signIn, ADMIN, EDITOR, VIEWER, bodyText, q, qa, buttonByText, click, flush, gate } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const stack = { id: 7, name: 'shop', compose_content: 'services: {}', env_content: 'A=1' };
const okResult = {
  ok: false,
  counts: { block: 1, warn: 1, info: 0 },
  findings: [
    { code: 'port_clash', severity: 'block', message: 'Port 80 is taken', overridable: true },
    { code: 'unset_var', severity: 'warn', message: 'FOO is unset' },
  ],
  plan: { baseline: 'what runs now', recreated: [{ service: 'web', changes: ['image'] }], created: ['db'], removed: [], unchanged: [] },
};

test('the button is disabled without a saved stack and no request is sent', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  h.mount(StackCheck, { props: { stack: null } });
  const btn = buttonByText('Check this stack');
  assert.equal(btn.disabled, true);
  await click(btn);
  h.mount(StackCheck, { props: { stack: { name: 'unsaved' } } });
  assert.equal(qa('button[disabled]').length, 2);
  assert.equal(api.calls.length, 0);
});

test('an editor sends the editor text, sees findings and the deploy plan', async () => {
  signIn(EDITOR);
  const api = h.mockApi({ 'POST /api/preflight/stack': { body: okResult } });
  h.mount(StackCheck, { props: { stack } });
  assert.match(bodyText(), /The text in the editor is checked/);
  await click(buttonByText('Check this stack'));

  assert.equal(api.calls.length, 1);
  assert.deepEqual(api.calls[0].json, { stack_id: 7, compose_content: 'services: {}', env_content: 'A=1' });
  const text = bodyText();
  assert.match(text, /1 blocking problem, 1 warning/);
  assert.match(text, /Port 80 is taken/);
  assert.match(text, /an administrator can proceed anyway/);
  assert.match(text, /FOO is unset/);
  assert.match(text, /What a deploy would do \(compared with what runs now\)/);
  assert.match(text, /Will be recreated.*web \(image\)/);
  assert.match(text, /Will be created.*db/);
  assert.ok(buttonByText('Check again'));
});

test('a viewer only checks the stored definition: no content in the payload', async () => {
  signIn(VIEWER);
  const api = h.mockApi({ 'POST /api/preflight/stack': { body: { ok: true, counts: {}, findings: [] } } });
  h.mount(StackCheck, { props: { stack } });
  assert.match(bodyText(), /The saved definition is checked/);
  await click(buttonByText('Check this stack'));
  assert.deepEqual(api.calls[0].json, { stack_id: 7 });
  assert.match(bodyText(), /No problems found\./);
  assert.match(bodyText(), /Nothing to report\./);
});

test('a missing findings array is tolerated', async () => {
  signIn(ADMIN);
  h.mockApi({ 'POST /api/preflight/stack': { body: { ok: true, counts: { info: 2 } } } });
  h.mount(StackCheck, { props: { stack } });
  await click(buttonByText('Check this stack'));
  assert.match(bodyText(), /No problems found \(2 notes\)\./);
});

test('4xx, 403 and network failures are shown with a retry that works', async () => {
  signIn(ADMIN);
  let mode = 'invalid';
  const api = h.mockApi({
    'POST /api/preflight/stack': () => {
      if (mode === 'invalid') return { status: 400, body: { error: 'compose is not valid YAML' } };
      if (mode === 'forbidden') return { status: 403, body: { error: 'Forbidden' } };
      if (mode === 'down') return { networkError: true };
      return { body: { ok: true, counts: {}, findings: [] } };
    },
  });
  h.mount(StackCheck, { props: { stack } });
  await click(buttonByText('Check this stack'));
  assert.match(q('[role="alert"]').textContent, /compose is not valid YAML/);

  mode = 'forbidden';
  await click(buttonByText('Try again'));
  assert.match(q('[role="alert"]').textContent, /Forbidden/);

  mode = 'down';
  await click(buttonByText('Try again'));
  assert.match(q('[role="alert"]').textContent, /server is unreachable/);

  mode = 'ok';
  await click(buttonByText('Try again'));
  assert.equal(q('[role="alert"]'), null);
  assert.match(bodyText(), /No problems found/);
  assert.equal(api.calls.length, 4);
});

test('while checking the button is disabled so a double click sends one request', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({ 'POST /api/preflight/stack': async () => { await g.wait(); return { body: { ok: true, counts: {}, findings: [] } }; } });
  h.mount(StackCheck, { props: { stack } });
  await click(buttonByText('Check this stack'));
  assert.equal(buttonByText(/Checking/).disabled, true);
  assert.match(q('[role="status"]').textContent, /Checking/);
  await click(buttonByText(/Checking/));
  await g.open();
  assert.equal(api.calls.length, 1);
  assert.match(bodyText(), /No problems found/);
});

test('editing the stack marks the result stale and switching stack clears it', async () => {
  signIn(ADMIN);
  h.mockApi({ 'POST /api/preflight/stack': { body: { ok: true, counts: {}, findings: [] } } });
  const w = h.mount(StackCheck, { props: { stack: { ...stack } } });
  await click(buttonByText('Check this stack'));
  assert.doesNotMatch(bodyText(), /editor has changed/);
  await w.setProps({ stack: { ...stack, compose_content: 'services: {web: {}}' } });
  assert.match(bodyText(), /the editor has changed since this check/);
  await w.setProps({ stack: { id: 8, name: 'other', compose_content: '', env_content: '' } });
  assert.equal(q('.sf-check-result'), null);
});

test('an answer that arrives after switching stacks is ignored', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ 'POST /api/preflight/stack': async () => { await g.wait(); return { body: { ok: true, counts: {}, findings: [] } }; } });
  const w = h.mount(StackCheck, { props: { stack: { ...stack } } });
  await click(buttonByText('Check this stack'));
  await w.setProps({ stack: { id: 9, name: 'b', compose_content: '', env_content: '' } });
  await g.open();
  assert.equal(q('.sf-check-result'), null, 'stale result must not be shown for the new stack');
  assert.ok(buttonByText('Check this stack'), 'button is usable again');
});
