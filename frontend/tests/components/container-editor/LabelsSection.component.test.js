import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import LabelsSection from '../../../src/features/container-editor/sections/LabelsSection.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, mountSection, setValue } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

const spec = () => ({ labels: { 'com.docker.compose.project': 'shop', 'com.example.team': 'platform', owner: 'ops' } });
function setup(options = { spec: spec() }) {
  const mounted = mountSection(LabelsSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const row = (n) => $(`[role="group"][aria-label="Label ${n}"]`);
const nameOf = (n) => byLabel('Name', row(n));
const valueOf = (n) => byLabel('Value', row(n));
const rowErrors = (n) => [...row(n).querySelectorAll('.ce-error')].map((e) => e.textContent);

test('LabelsSection lists labels sorted by name', () => {
  setup();
  assert.deepEqual($$('[role="group"]').map((_, i) => nameOf(i + 1).value), ['com.docker.compose.project', 'com.example.team', 'owner']);
  assert.equal(valueOf(3).value, 'ops');
});

test('LabelsSection shows an empty state', () => {
  setup({ spec: { labels: {} } });
  assert.match($('.ce-empty').textContent, /No labels\./);
});

test('LabelsSection locks Compose-managed labels: read-only, with an explanation, and not removable', async () => {
  const { form } = setup();
  assert.equal(nameOf(1).disabled, true);
  assert.equal(valueOf(1).disabled, true);
  assert.match(row(1).textContent, /Managed by Compose or Swarm/);
  const remove = button('Remove label 1');
  assert.equal(remove.disabled, true);
  assert.equal(remove.title, 'This label is managed by Compose or Swarm.');
  remove.click();
  await flush();
  assert.equal(form.labels.length, 3);

  assert.equal(nameOf(2).disabled, false);
  assert.equal(button('Remove label 2').disabled, false);
  assert.equal(button('Remove label 2').title, 'Remove');
});

test('LabelsSection adds, edits and removes ordinary labels', async () => {
  const { form } = setup();
  button('+ Add label').click();
  await flush();
  assert.equal(form.labels.length, 4);
  assert.equal(form.labels[3].locked, false);
  setValue(nameOf(4), 'tier');
  setValue(valueOf(4), 'web');
  await flush();
  assert.deepEqual([form.labels[3].key, form.labels[3].value], ['tier', 'web']);
  assert.deepEqual(rowErrors(4), []);

  button('Remove label 2').click();
  await flush();
  assert.deepEqual(form.labels.map((l) => l.key), ['com.docker.compose.project', 'owner', 'tier']);
});

test('LabelsSection validates names', async () => {
  setup();
  setValue(nameOf(3), 'com.example.team');
  await flush();
  assert.deepEqual(rowErrors(3), ['com.example.team is defined twice.']);
  assert.equal(nameOf(3).getAttribute('aria-invalid'), 'true');

  setValue(nameOf(3), '');
  await flush();
  assert.deepEqual(rowErrors(3), ['A label needs a name.']);

  setValue(nameOf(3), 'x'.repeat(257));
  await flush();
  assert.deepEqual(rowErrors(3), ['That label name is not valid.']);

  setValue(nameOf(3), 'owner');
  await flush();
  assert.deepEqual(rowErrors(3), []);
});
