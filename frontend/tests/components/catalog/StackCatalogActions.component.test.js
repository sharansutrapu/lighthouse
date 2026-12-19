import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import StackCatalogActions from '../../../src/features/catalog/StackCatalogActions.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { harness, signIn, ADMIN, bodyText, q, qa, buttonByText, click, setValue, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const stack = (over = {}) => ({ id: 7, name: 'Shop', ...over });
const form = () => q('form');
const submit = async () => {
  form().dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const mountActions = (props = { stack: stack() }) => h.mount(StackCatalogActions, { props });

test('renders nothing without a saved stack', () => {
  mountActions({ stack: null });
  assert.equal(q('.lh-card'), null);
  mountActions({ stack: { name: 'unsaved' } });
  assert.equal(qa('.lh-card').length, 0);
});

test('shows the three actions collapsed; clicking toggles the form and aria-pressed', async () => {
  mountActions();
  assert.equal(form(), null);
  assert.deepEqual(qa('.lh-actions button').map((b) => b.textContent.trim()), ['Clone Stack', 'Save as Template', 'Read-Only Move Plan']);
  await click(buttonByText('Clone Stack'));
  assert.ok(form());
  assert.equal(buttonByText('Clone Stack').getAttribute('aria-pressed'), 'true');
  await click(buttonByText('Clone Stack'));
  assert.equal(form(), null, 'clicking the active action again closes it');
});

test('slot contract: the component takes the stack under the `stack` prop, as FeatureSlot passes it', async () => {
  const { default: feature } = await import('../../../src/features/catalog/index.js');
  const entry = feature.slots.find((s) => s.slot === 'stack-detail');
  assert.equal(entry.component, StackCatalogActions);
  assert.ok('stack' in StackCatalogActions.props, 'the context key for stack-detail is { stack }');
  assert.equal('stackId' in StackCatalogActions.props, false);
});

test('clone: prefilled lower-cased name, validation, payload and success message', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ 'POST /api/stacks/7/clone': { status: 201, body: { name: 'shop-copy' } } });
  mountActions();
  await click(buttonByText('Clone Stack'));
  const input = q('input');
  assert.equal(input.value, 'shop-copy');
  await setValue(input, 'Bad Name');
  await submit();
  assert.match(q('[role="alert"]').textContent, /Use lowercase letters, digits/);
  await setValue(input, '');
  await submit();
  assert.match(q('[role="alert"]').textContent, /Enter a stack name\./);
  await setValue(input, 'x'.repeat(65));
  await submit();
  assert.match(q('[role="alert"]').textContent, /at most 64 characters/);
  assert.equal(api.calls.length, 0);
  assert.equal(buttonByText('Clone').disabled, false, 'a validation failure does not leave the form locked');

  await setValue(input, '  shop-v2  ');
  await submit();
  assert.deepEqual(api.calls[0].json, { new_name: 'shop-v2' });
  assert.match(q('[role="status"]').textContent, /Cloned to "shop-copy"\./);
  assert.equal(sharedState.toast.title, 'Stack cloned');
  assert.equal(q('[role="alert"]'), null);
});

test('clone errors: 409 name clash, 403 and offline', async () => {
  signIn(ADMIN);
  let mode = 409;
  h.mockApi({ 'POST /api/stacks/7/clone': () => (mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 409 ? 'A stack with that name exists' : 'Not allowed' } }) });
  mountActions();
  await click(buttonByText('Clone Stack'));
  await submit();
  assert.match(q('[role="alert"]').textContent, /A stack with that name exists/);
  mode = 403;
  await submit();
  assert.match(q('[role="alert"]').textContent, /Not allowed/);
  mode = 'net';
  await submit();
  assert.match(q('[role="alert"]').textContent, /unreachable/);
  assert.equal(q('[role="status"]'), null);
  assert.equal(sharedState.toast.visible, false);
});

test('clone cannot be double submitted and the inputs lock while working', async () => {
  const g = gate();
  const api = h.mockApi({ 'POST /api/stacks/7/clone': async () => { await g.wait(); return { body: { name: 'shop-copy' } }; } });
  mountActions();
  await click(buttonByText('Clone Stack'));
  await submit();
  assert.equal(buttonByText('Working…').disabled, true);
  assert.equal(q('input').disabled, true);
  await submit();
  await click(buttonByText('Save as Template'));
  assert.equal(buttonByText('Clone Stack').getAttribute('aria-pressed'), 'true', 'cannot switch mode while busy');
  await g.open();
  assert.equal(api.calls.length, 1);
});

test('save as template posts name and slug; shows the saved slug', async () => {
  const api = h.mockApi({ 'POST /api/stacks/7/save-as-template': { status: 201, body: { slug: 'shop-tpl' } } });
  mountActions();
  await click(buttonByText('Save as Template'));
  const [name, slug] = qa('input');
  assert.equal(name.value, 'Shop');
  assert.equal(slug.value, '');
  assert.equal(slug.getAttribute('placeholder'), 'my-stack-tpl');
  await setValue(name, '  Shop template ');
  await setValue(slug, ' shop-tpl ');
  await submit();
  assert.deepEqual(api.calls[0].json, { name: 'Shop template', slug: 'shop-tpl' });
  assert.match(q('[role="status"]').textContent, /Saved template "shop-tpl"\. Find it in the App Catalog\./);
  assert.equal(sharedState.toast.title, 'Template saved');
});

test('save as template: server rejection is shown', async () => {
  h.mockApi({ 'POST /api/stacks/7/save-as-template': { status: 400, body: { error: 'slug already used' } } });
  mountActions();
  await click(buttonByText('Save as Template'));
  await submit();
  assert.match(q('[role="alert"]').textContent, /slug already used/);
  assert.equal(q('[role="status"]'), null);
});

test('move plan posts the host and lists the steps; read-only (no toast)', async () => {
  const api = h.mockApi({ 'POST /api/stacks/7/move-plan': { body: { steps: ['1. Stop the stack', '2. Copy volumes to node-2'] } } });
  mountActions();
  await click(buttonByText('Read-Only Move Plan'));
  await setValue(q('input'), ' node-2 ');
  await submit();
  assert.deepEqual(api.calls[0].json, { target_host: 'node-2' });
  assert.deepEqual(qa('.lh-code div').map((d) => d.textContent), ['1. Stop the stack', '2. Copy volumes to node-2']);
  assert.equal(sharedState.toast.visible, false);
  assert.equal(buttonByText('Show plan').disabled, false);
});

test('move plan error, then switching mode clears the previous output', async () => {
  let fail = true;
  h.mockApi({ 'POST /api/stacks/7/move-plan': () => (fail ? { status: 400, body: { error: 'unknown host' } } : { body: { steps: ['a'] } }) });
  mountActions();
  await click(buttonByText('Read-Only Move Plan'));
  await submit();
  assert.match(q('[role="alert"]').textContent, /unknown host/);
  fail = false;
  await submit();
  assert.equal(qa('.lh-code div').length, 1);
  await click(buttonByText('Clone Stack'));
  assert.equal(q('.lh-code'), null);
  assert.equal(q('[role="alert"]'), null);
});

test('the stack id is encoded into the URL', async () => {
  const api = h.mockApi({ 'POST /api/stacks/*': { body: { name: 'x' } } });
  mountActions({ stack: stack({ id: 'a/b c' }) });
  await click(buttonByText('Clone Stack'));
  await submit();
  assert.equal(api.calls[0].path, '/api/stacks/a%2Fb%20c/clone');
});

test('switching to another stack resets the panel; a late answer for the old stack is ignored', async () => {
  const g = gate();
  h.mockApi({ 'POST /api/stacks/7/clone': async () => { await g.wait(); return { body: { name: 'late-copy' } }; } });
  const w = mountActions();
  await click(buttonByText('Clone Stack'));
  await submit();
  await w.setProps({ stack: stack({ id: 8, name: 'Other' }) });
  assert.equal(form(), null);
  await g.open();
  assert.equal(q('[role="status"]'), null);
  assert.doesNotMatch(bodyText(), /late-copy/);
  assert.equal(sharedState.toast.visible, false);
});

test('a response arriving after unmount is dropped', async () => {
  const g = gate();
  h.mockApi({ 'POST /api/stacks/7/clone': async () => { await g.wait(); return { body: { name: 'late' } }; } });
  const w = mountActions();
  await click(buttonByText('Clone Stack'));
  await submit();
  w.unmount();
  await g.open();
  assert.equal(sharedState.toast.visible, false);
});
