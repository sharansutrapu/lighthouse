import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import BasicsSection from '../../../src/features/container-editor/sections/BasicsSection.vue';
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
  const mounted = mountSection(BasicsSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const errorOf = (label) => {
  const control = byLabel(label);
  return control.closest('.ce-field').querySelector('.ce-error')?.textContent ?? '';
};

test('BasicsSection shows the container settings it edits', () => {
  setup();
  assert.equal($('h2').textContent, 'Basics');
  assert.equal(byLabel('Image').value, 'registry.example.com/team/web:1.4.2');
  assert.equal(byLabel('Name').value, 'web');
  assert.equal(byLabel('Command').value, "nginx -g 'daemon off;'");
  assert.equal(byLabel('Entrypoint').value, '/docker-entrypoint.sh');
  assert.equal(byLabel('User').value, '1000:1000');
  assert.equal(byLabel('Working directory').value, '/app');
  assert.equal(byLabel('Host name').value, 'web-1');
  assert.equal(byLabel('Stop signal').value, 'SIGQUIT');
  assert.equal(byLabel('Stop timeout (seconds)').value, '20');
  assert.equal(byLabel('Init process').value, 'true');
  assert.equal($$('.ce-error').length, 0, 'a valid spec has no messages');
});

test('BasicsSection marks Image and Name as required', () => {
  setup();
  const required = $$('.ce-req').map((s) => s.closest('label').textContent.replace('*', '').trim());
  assert.deepEqual(required, ['Image', 'Name']);
});

test('BasicsSection writes typed values into the form', async () => {
  const { form } = setup();
  setValue(byLabel('Image'), 'nginx:1.27');
  setValue(byLabel('Name'), 'web-2');
  setValue(byLabel('Command'), 'sleep 10');
  setValue(byLabel('Init process'), 'false');
  await flush();
  assert.equal(form.image, 'nginx:1.27');
  assert.equal(form.name, 'web-2');
  assert.equal(form.command, 'sleep 10');
  assert.equal(form.init, 'false');
  assert.equal($$('.ce-error').length, 0);
});

test('BasicsSection shows a message and marks the field invalid for a missing or malformed image', async () => {
  setup();
  const image = byLabel('Image');
  setValue(image, '');
  await flush();
  assert.equal(errorOf('Image'), 'An image is required.');
  assert.equal(image.getAttribute('aria-invalid'), 'true');
  assert.ok(image.getAttribute('aria-describedby').includes(`${image.id}-error`));
  assert.equal($('.ce-error').getAttribute('role'), 'alert');

  setValue(image, 'bad image');
  await flush();
  assert.equal(errorOf('Image'), 'That is not a valid image reference.');

  setValue(image, 'nginx');
  await flush();
  assert.equal(errorOf('Image'), '');
  assert.equal(image.getAttribute('aria-invalid'), null);
});

test('BasicsSection validates name, user, working directory, host names, stop signal and stop timeout', async () => {
  setup();
  const cases = [
    ['Name', '', /A name is required\./],
    ['Name', 'a', /Use letters, digits/],
    ['Name', 'bad name', /Use letters, digits/],
    ['User', 'bad user!', /Use a user or uid/],
    ['Working directory', 'relative/path', /Use an absolute path\./],
    ['Host name', '-bad', /not a valid host name/],
    ['Domain name', 'x y', /not a valid domain name/],
    ['Stop signal', 'sigterm', /Use a signal name such as SIGTERM\./],
    ['Stop timeout (seconds)', '5000', /Use 0 to 3600 seconds\./],
    ['Stop timeout (seconds)', 'abc', /Use 0 to 3600 seconds\./],
    ['Command', "echo 'unterminated", /.+/],
  ];
  for (const [label, value, message] of cases) {
    const control = byLabel(label);
    const previous = control.value;
    setValue(control, value);
    await flush();
    assert.match(errorOf(label), message, `${label} = ${JSON.stringify(value)}`);
    assert.equal(control.getAttribute('aria-invalid'), 'true');
    setValue(control, previous);
    await flush();
    assert.equal(errorOf(label), '', `${label} restored`);
  }
});

test('BasicsSection accepts valid boundary values', async () => {
  setup();
  for (const [label, value] of [['Name', 'ab'], ['User', '0'], ['User', 'app:app'], ['Stop timeout (seconds)', '0'], ['Stop timeout (seconds)', '3600'], ['Stop signal', 'SIGKILL'], ['Working directory', '/']]) {
    setValue(byLabel(label), value);
    await flush();
    assert.equal(errorOf(label), '', `${label} = ${value}`);
  }
});

test('BasicsSection toggles TTY and stdin and reflects the current state', async () => {
  const { form } = setup();
  const [tty, stdin] = $$('.ce-check input');
  assert.equal(tty.checked, false);
  setValue(tty, true);
  setValue(stdin, true);
  await flush();
  assert.equal(form.tty, true);
  assert.equal(form.stdin_open, true);
  setValue(tty, false);
  await flush();
  assert.equal(form.tty, false);
});

test('BasicsSection explains that changing the image or name recreates the container', () => {
  setup();
  assert.match($('.ce-hint').textContent, /Changing the image recreates the container/);
  assert.match($$('.ce-hint').map((h) => h.textContent).join(' '), /use Rename for a quick rename/);
});
