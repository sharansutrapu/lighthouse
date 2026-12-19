import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import ResourcesSection from '../../../src/features/container-editor/sections/ResourcesSection.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $$, byLabel, mountSection, setValue } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

function setup(options) {
  const mounted = mountSection(ResourcesSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const errorOf = (label) => byLabel(label).closest('.ce-field').querySelector('.ce-error')?.textContent ?? '';

test('ResourcesSection shows the limits and restart policy of the container', () => {
  setup();
  assert.equal(byLabel('Restart policy').value, 'on-failure');
  assert.equal(byLabel('Maximum retries').value, '5');
  assert.match(byLabel('Memory limit').value, /^512\s?m/i);
  assert.match(byLabel('Memory + swap limit').value, /^1\s?g/i);
  assert.equal(byLabel('CPUs').value, '1.5');
  assert.equal(byLabel('CPU shares').value, '512');
  assert.equal(byLabel('Process limit').value, '200');
  assert.equal($$('.ce-error').length, 0);
});

test('ResourcesSection shows maximum retries only for the on-failure policy', async () => {
  const { form } = setup();
  setValue(byLabel('Restart policy'), 'always');
  await flush();
  assert.equal(form.restart_policy, 'always');
  assert.equal(byLabel('Maximum retries'), null);
  setValue(byLabel('Restart policy'), 'on-failure');
  await flush();
  assert.ok(byLabel('Maximum retries'));
});

test('ResourcesSection validates retries, memory, swap, CPUs, shares and process limit', async () => {
  setup();
  const cases = [
    ['Maximum retries', '-1', 'Use 0 (no limit) to 1000000.'],
    ['Maximum retries', 'lots', 'Use 0 (no limit) to 1000000.'],
    ['Memory limit', 'lots', 'Use a size such as 512m or 2g.'],
    ['Memory limit', '1m', 'The memory limit must be at least 6 MiB.'],
    ['Memory + swap limit', 'lots', 'Use a size such as 1g, -1 for unlimited, or leave it empty.'],
    ['Memory + swap limit', '256m', 'Memory + swap cannot be smaller than the memory limit.'],
    ['CPUs', 'many', 'Use a number of CPUs such as 0.5 or 2.'],
    ['CPU shares', '1', 'Use 0 or a value from 2 to 262144.'],
    ['CPU shares', '999999', 'Use 0 or a value from 2 to 262144.'],
    ['Process limit', 'x', 'Use a whole number.'],
  ];
  for (const [label, value, message] of cases) {
    const control = byLabel(label);
    const before = control.value;
    setValue(control, value);
    await flush();
    assert.equal(errorOf(label), message, `${label}=${value}`);
    assert.equal(control.getAttribute('aria-invalid'), 'true');
    setValue(control, before);
    await flush();
    assert.equal(errorOf(label), '', `${label} restored`);
  }
});

test('ResourcesSection accepts empty values (no limit) and valid sizes', async () => {
  setup();
  for (const [label, value] of [['Memory limit', ''], ['Memory + swap limit', ''], ['CPUs', ''], ['CPU shares', ''], ['Process limit', ''], ['Memory limit', '2g'], ['Memory + swap limit', '-1'], ['CPUs', '0.5'], ['CPU shares', '2'], ['Maximum retries', '0']]) {
    setValue(byLabel(label), value);
    await flush();
    assert.equal(errorOf(label), '', `${label}=${JSON.stringify(value)}`);
  }
});

test('ResourcesSection requires a memory limit before a swap limit can be set', async () => {
  const { form } = setup({ spec: { restart_policy: 'no' } });
  setValue(byLabel('Memory + swap limit'), '1g');
  await flush();
  assert.equal(errorOf('Memory + swap limit'), 'Set a memory limit first.');
  setValue(byLabel('Memory limit'), '512m');
  await flush();
  assert.equal(errorOf('Memory + swap limit'), '');
  assert.equal(form.memory, '512m');
});
