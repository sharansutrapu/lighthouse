import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import LoggingSection from '../../../src/features/container-editor/sections/LoggingSection.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, mountSection, setValue } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

function setup(options) {
  const mounted = mountSection(LoggingSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const errorOf = (label) => byLabel(label).closest('.ce-field').querySelector('.ce-error')?.textContent ?? '';
const row = (n) => $(`[role="group"][aria-label="Log option ${n}"]`);

test('LoggingSection shows driver, rotation limits and the remaining driver options', () => {
  setup();
  assert.equal(byLabel('Log driver').value, 'json-file');
  assert.equal(byLabel('Maximum size of a log file').value, '10m');
  assert.equal(byLabel('Number of log files to keep').value, '3');
  assert.equal($$('[role="group"]').length, 1);
  assert.equal(byLabel('Option', row(1)).value, 'labels');
  assert.equal(byLabel('Value', row(1)).value, 'team');
});

test('LoggingSection suggests the common logging drivers', () => {
  setup();
  const list = $('#ce-log-drivers');
  assert.equal(byLabel('Log driver').getAttribute('list'), 'ce-log-drivers');
  const drivers = $$('option', list).map((o) => o.value);
  assert.ok(['json-file', 'local', 'journald', 'syslog', 'none'].every((d) => drivers.includes(d)));
});

test('LoggingSection writes values into the form', async () => {
  const { form } = setup();
  setValue(byLabel('Log driver'), 'local');
  setValue(byLabel('Maximum size of a log file'), '50m');
  setValue(byLabel('Number of log files to keep'), '5');
  await flush();
  assert.deepEqual([form.log_driver, form.log_max_size, form.log_max_file], ['local', '50m', '5']);
  assert.equal($$('.ce-error').length, 0);
});

test('LoggingSection validates driver, size and file count', async () => {
  setup();
  const cases = [
    ['Log driver', 'Bad Driver', 'That is not a valid logging driver name.'],
    ['Maximum size of a log file', 'ten', 'Use a size such as 10m.'],
    ['Maximum size of a log file', '10mb', 'Use a size such as 10m.'],
    ['Number of log files to keep', '0', 'Use a positive number.'],
    ['Number of log files to keep', 'x', 'Use a positive number.'],
    ['Number of log files to keep', '1234567', 'Use a positive number.'],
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
    assert.equal(errorOf(label), '');
  }
  for (const [label, value] of [['Log driver', ''], ['Maximum size of a log file', '1g'], ['Maximum size of a log file', '4096'], ['Number of log files to keep', '1']]) {
    setValue(byLabel(label), value);
    await flush();
    assert.equal(errorOf(label), '', `${label}=${value}`);
  }
});

test('LoggingSection adds, edits and removes driver options and validates their names', async () => {
  const { form } = setup({ spec: { log_options: {} } });
  assert.match($('.ce-empty').textContent, /No other options\./);
  button('+ Add option').click();
  button('+ Add option').click();
  await flush();
  assert.equal(form.log_options.length, 2);

  setValue(byLabel('Option', row(1)), 'tag');
  setValue(byLabel('Value', row(1)), '{{.Name}}');
  setValue(byLabel('Option', row(2)), 'tag');
  await flush();
  assert.deepEqual([...row(2).querySelectorAll('.ce-error')].map((e) => e.textContent), ['tag is defined twice.']);

  setValue(byLabel('Option', row(2)), 'max-size');
  await flush();
  assert.match(row(2).querySelector('.ce-error').textContent, /max-size is defined twice\./, 'the dedicated size field owns max-size');

  setValue(byLabel('Option', row(2)), '');
  setValue(byLabel('Value', row(2)), 'orphan');
  await flush();
  assert.equal(row(2).querySelector('.ce-error').textContent, 'An option needs a name.');

  button('Remove log option 2').click();
  await flush();
  assert.deepEqual(form.log_options.map((o) => [o.key, o.value]), [['tag', '{{.Name}}']]);
});
