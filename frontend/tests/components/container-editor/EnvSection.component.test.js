import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import EnvSection from '../../../src/features/container-editor/sections/EnvSection.vue';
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
  const mounted = mountSection(EnvSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const row = (n) => $(`[role="group"][aria-label="Variable ${n}"]`);
const nameOf = (n) => byLabel('Name', row(n));
const valueOf = (n) => byLabel('Value', row(n));
const rowError = (n) => row(n).querySelector('.ce-error')?.textContent ?? '';

test('EnvSection lists variables; secret values are never shown', () => {
  setup();
  assert.equal($$('[role="group"]').length, 3);
  assert.equal(nameOf(1).value, 'LOG_LEVEL');
  assert.equal(valueOf(1).value, 'info');
  assert.equal(nameOf(3).value, 'MOTD');

  const secret = row(2);
  assert.equal(nameOf(2).value, 'DB_PASSWORD');
  assert.equal(nameOf(2).disabled, true);
  assert.equal(valueOf(2).value, '');
  assert.equal(valueOf(2).disabled, true);
  assert.equal(valueOf(2).placeholder, 'hidden, kept as it is');
  assert.ok(button('Replace the value of DB_PASSWORD', secret));
});

test('EnvSection shows an empty state and adds a blank variable', async () => {
  const { form } = setup({ spec: { env: [] } });
  assert.match($('.ce-empty').textContent, /No environment variables\./);
  button('+ Add variable').click();
  await flush();
  assert.equal(form.env.length, 1);
  assert.equal($('.ce-empty'), null);
  setValue(nameOf(1), 'NEW_VAR');
  setValue(valueOf(1), 'x');
  await flush();
  assert.deepEqual([form.env[0].key, form.env[0].value], ['NEW_VAR', 'x']);
  assert.equal(rowError(1), '', 'a blank row is not an error while empty and valid once filled');
});

test('EnvSection removes the chosen variable', async () => {
  const { form } = setup();
  button('Remove variable 1').click();
  await flush();
  assert.deepEqual(form.env.map((e) => e.key), ['DB_PASSWORD', 'MOTD']);
  assert.equal($$('[role="group"]').length, 2);
});

test('EnvSection replaces a hidden secret with a new value, and can keep the old one again', async () => {
  const { form } = setup();
  button('Replace the value of DB_PASSWORD').click();
  await flush();
  assert.equal(form.env[1].masked, false);
  assert.equal(nameOf(2).disabled, false);
  assert.equal(valueOf(2).disabled, false);
  assert.equal(valueOf(2).type, 'password', 'secret-looking names use a password input');
  assert.match(row(2).textContent, /Empty: the variable will be set to an empty value\. Choose Keep old/);

  setValue(valueOf(2), 'hunter2');
  await flush();
  assert.equal(form.env[1].value, 'hunter2');
  assert.doesNotMatch(row(2).textContent, /Empty: the variable/);

  button('Keep the existing value of DB_PASSWORD').click();
  await flush();
  assert.equal(form.env[1].masked, true);
  assert.equal(form.env[1].value, '', 'the typed value is dropped');
  assert.equal(valueOf(2).disabled, true);
});

test('EnvSection can reveal and hide a secret-looking value', async () => {
  const { form } = setup();
  button('+ Add variable').click();
  await flush();
  setValue(nameOf(4), 'API_TOKEN');
  setValue(valueOf(4), 'abc');
  await flush();
  assert.equal(valueOf(4).type, 'password');
  const toggle = button('Show the value of API_TOKEN');
  assert.equal(toggle.getAttribute('aria-pressed'), 'false');
  toggle.click();
  await flush();
  assert.equal(valueOf(4).type, 'text');
  assert.equal(button('Show the value of API_TOKEN').getAttribute('aria-pressed'), 'true');
  assert.equal(button('Show the value of API_TOKEN').textContent.trim(), 'Hide');
  button('Show the value of API_TOKEN').click();
  await flush();
  assert.equal(valueOf(4).type, 'password');
  assert.equal(form.env[3].reveal, false);

  setValue(nameOf(4), 'COLOR');
  await flush();
  assert.equal(valueOf(4).type, 'text');
  assert.equal(button('Show the value of COLOR'), undefined, 'no toggle for ordinary names');
});

test('EnvSection validates variable names', async () => {
  const { form } = setup();
  setValue(nameOf(1), 'MOTD');
  await flush();
  assert.equal(rowError(3), 'MOTD is defined twice.', 'the later duplicate is flagged');
  assert.equal(nameOf(3).getAttribute('aria-invalid'), 'true');
  assert.equal(rowError(1), '');

  setValue(nameOf(1), 'HAS SPACE');
  await flush();
  assert.equal(rowError(1), 'A name cannot contain spaces or "=".');
  setValue(nameOf(1), 'A=B');
  await flush();
  assert.equal(rowError(1), 'A name cannot contain spaces or "=".');

  setValue(nameOf(1), '');
  await flush();
  assert.equal(rowError(1), 'A variable needs a name.');

  setValue(nameOf(1), 'LOG_LEVEL');
  await flush();
  assert.equal(rowError(1), '');
  assert.equal(form.env[0].key, 'LOG_LEVEL');
});
