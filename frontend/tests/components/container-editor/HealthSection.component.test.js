import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import HealthSection from '../../../src/features/container-editor/sections/HealthSection.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, byLabel, mountSection, setValue } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

function setup(options) {
  const mounted = mountSection(HealthSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const errorOf = (label) => byLabel(label).closest('.ce-field').querySelector('.ce-error')?.textContent ?? '';
const modeSelect = () => byLabel('Healthcheck');

test('HealthSection shows a custom healthcheck with all of its fields', () => {
  setup();
  assert.equal(modeSelect().value, 'custom');
  assert.equal(byLabel('Run the command as').value, 'shell');
  assert.equal(byLabel('Command').value, 'curl -f http://localhost/ || exit 1');
  assert.equal(byLabel('Interval').value, '30s');
  assert.equal(byLabel('Timeout').value, '5s');
  assert.equal(byLabel('Start period').value, '10s');
  assert.equal(byLabel('Start interval').value, '');
  assert.equal(byLabel('Retries').value, '3');
  assert.match($('.ce-hint').textContent, /Exit code 0 means healthy/);
});

test('HealthSection hides the custom fields when inheriting or disabling the check', async () => {
  const { form } = setup({ spec: { healthcheck: null } });
  assert.equal(modeSelect().value, 'inherit');
  assert.equal(byLabel('Command'), null);
  assert.equal($$('.ce-input').length, 1);

  setValue(modeSelect(), 'custom');
  await flush();
  assert.equal(form.health.mode, 'custom');
  assert.ok(byLabel('Command'));
  assert.equal(byLabel('Retries').value, '');

  setValue(modeSelect(), 'none');
  await flush();
  assert.equal(byLabel('Command'), null);
  assert.equal(modeSelect().value, 'none');
});

test('HealthSection recognises a disabled healthcheck from the spec', () => {
  setup({ spec: { healthcheck: { test: ['NONE'] } } });
  assert.equal(modeSelect().value, 'none');
});

test('HealthSection switches between shell and program wording', async () => {
  const { form } = setup();
  setValue(byLabel('Run the command as'), 'exec');
  await flush();
  assert.equal(form.health.kind, 'exec');
  assert.match($$('.ce-hint').map((h) => h.textContent).join(' '), /A program followed by its arguments; quotes group words\./);
});

test('HealthSection validates durations and retries', async () => {
  setup();
  for (const label of ['Interval', 'Timeout', 'Start period', 'Start interval']) {
    setValue(byLabel(label), 'soon');
    await flush();
    assert.equal(errorOf(label), 'Use a duration such as 30s or 1m30s (1 ms to 24 h).', label);
    assert.equal(byLabel(label).getAttribute('aria-invalid'), 'true');
    setValue(byLabel(label), '1m30s');
    await flush();
    assert.equal(errorOf(label), '', label);
  }
  setValue(byLabel('Interval'), '25h');
  await flush();
  assert.match(errorOf('Interval'), /1 ms to 24 h/);

  for (const bad of ['-1', '1001', 'many', '1.5']) {
    setValue(byLabel('Retries'), bad);
    await flush();
    assert.equal(errorOf('Retries'), 'Use 0 to 1000.', bad);
  }
  for (const good of ['0', '1000', '']) {
    setValue(byLabel('Retries'), good);
    await flush();
    assert.equal(errorOf('Retries'), '', JSON.stringify(good));
  }
});

test('HealthSection reports unbalanced quotes only for a program-style command', async () => {
  setup();
  setValue(byLabel('Command'), "curl 'http://localhost");
  await flush();
  assert.equal(errorOf('Command'), '', 'a shell command is passed through as written');
  setValue(byLabel('Run the command as'), 'exec');
  await flush();
  assert.notEqual(errorOf('Command'), '');
  assert.equal(byLabel('Command').getAttribute('aria-invalid'), 'true');
  setValue(byLabel('Command'), "curl 'http://localhost'");
  await flush();
  assert.equal(errorOf('Command'), '');
});

test('HealthSection shows no messages when the healthcheck is not custom', async () => {
  const { form } = setup();
  form.health.interval = 'garbage';
  await flush();
  assert.notEqual(errorOf('Interval'), '');
  setValue(modeSelect(), 'none');
  await flush();
  assert.equal($$('.ce-error').length, 0);
});
