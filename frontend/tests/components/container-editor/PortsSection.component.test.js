import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import PortsSection from '../../../src/features/container-editor/sections/PortsSection.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, mountSection, setValue, press } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

function setup(options) {
  const mounted = mountSection(PortsSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const row = (n) => $(`[role="group"][aria-label="Port mapping ${n}"]`);
const field = (n, label) => byLabel(label, row(n));
const rowError = (n) => [...row(n).querySelectorAll('.ce-error')].map((e) => e.textContent);
const exposeInput = () => $('input[aria-label="Exposed ports"]');

test('PortsSection renders published ports and exposed ports from the spec', () => {
  setup();
  assert.equal($$('[role="group"]').length, 2);
  assert.equal(field(1, 'Host IP').value, '127.0.0.1');
  assert.equal(field(1, 'Host port').value, '8080');
  assert.equal(field(1, 'Container port').value, '80');
  assert.equal(field(1, 'Protocol').value, 'tcp');
  assert.equal(field(2, 'Protocol').value, 'udp');
  assert.deepEqual($$('.ce-tag span').map((s) => s.textContent), ['9100/tcp']);
});

test('PortsSection shows an empty state, adds a row and removes it again', async () => {
  const { form } = setup({ spec: { ports: [], expose: [] } });
  assert.match($('.ce-empty').textContent, /No ports are published\./);
  button('+ Add port').click();
  await flush();
  assert.equal(form.ports.length, 1);
  assert.equal(form.ports[0].protocol, 'tcp');
  assert.deepEqual(rowError(1), [], 'an untouched new row is not an error');
  button('Remove port mapping 1').click();
  await flush();
  assert.equal(form.ports.length, 0);
});

test('PortsSection validates container port, host port, host IP and duplicates', async () => {
  const { form } = setup();
  setValue(field(1, 'Container port'), '0');
  await flush();
  assert.deepEqual(rowError(1), ['Use a container port from 1 to 65535.']);
  setValue(field(1, 'Container port'), '70000');
  await flush();
  assert.deepEqual(rowError(1), ['Use a container port from 1 to 65535.']);
  setValue(field(1, 'Container port'), 'http');
  await flush();
  assert.deepEqual(rowError(1), ['Use a container port from 1 to 65535.']);
  setValue(field(1, 'Container port'), '80');
  await flush();
  assert.deepEqual(rowError(1), []);

  setValue(field(1, 'Host port'), '99999');
  await flush();
  assert.match(rowError(1)[0], /Use a host port from 1 to 65535, or leave it empty/);
  setValue(field(1, 'Host port'), '');
  await flush();
  assert.deepEqual(rowError(1), [], 'an empty host port means a random port');

  setValue(field(1, 'Host IP'), '999.1.1.1');
  await flush();
  assert.deepEqual(rowError(1), ['That is not a valid IP address.']);
  setValue(field(1, 'Host IP'), '::1');
  await flush();
  assert.deepEqual(rowError(1), []);

  setValue(field(2, 'Host port'), '8080');
  setValue(field(1, 'Host port'), '8080');
  setValue(field(1, 'Host IP'), '');
  setValue(field(2, 'Protocol'), 'tcp');
  await flush();
  assert.deepEqual(rowError(2), ['8080/tcp is published twice.']);
  assert.equal(form.ports[1].protocol, 'tcp');
  assert.equal(field(2, 'Host port').getAttribute('aria-invalid'), 'true');
});

test('PortsSection exposes ports: a bare number becomes tcp, Enter adds, duplicates are refused', async () => {
  const { form } = setup();
  setValue(exposeInput(), '8080');
  const enter = press(exposeInput(), 'Enter');
  await flush();
  assert.equal(enter.defaultPrevented, true);
  assert.deepEqual(form.expose, ['9100/tcp', '8080/tcp']);

  setValue(exposeInput(), '53/UDP');
  await flush();
  button('Add', $('.ce-tag-add')).click();
  await flush();
  assert.deepEqual(form.expose, ['9100/tcp', '8080/tcp', '53/udp']);

  setValue(exposeInput(), '9100');
  press(exposeInput(), 'Enter');
  await flush();
  assert.equal($('.ce-tags .ce-error').textContent, '9100/tcp is already in the list.');
  assert.equal(form.expose.length, 3);
});

test('PortsSection refuses malformed exposed ports', async () => {
  const { form } = setup({ spec: { expose: [] } });
  for (const bad of ['abc', '0', '70000/tcp', '80/http', '8080/']) {
    setValue(exposeInput(), bad);
    press(exposeInput(), 'Enter');
    await flush();
    assert.equal($('.ce-tags .ce-error').textContent, 'Use a port such as 8080 or 53/udp.', bad);
  }
  assert.deepEqual(form.expose, []);
  setValue(exposeInput(), '65535');
  press(exposeInput(), 'Enter');
  await flush();
  assert.deepEqual(form.expose, ['65535/tcp']);
  assert.equal($('.ce-tags .ce-error'), null);
});

test('PortsSection reports invalid exposed ports already in the form', async () => {
  const { form } = setup({ spec: { expose: [] } });
  form.expose.push('bogus');
  await flush();
  const alerts = $$('p.ce-error[role="alert"]');
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].textContent, '"bogus" must look like 8080 or 53/udp.');
});

test('PortsSection removes an exposed port and toggles publish-all', async () => {
  const { form } = setup();
  button('Remove 9100/tcp').click();
  await flush();
  assert.deepEqual(form.expose, []);
  const publishAll = $('.ce-check input');
  assert.equal(publishAll.checked, false);
  setValue(publishAll, true);
  await flush();
  assert.equal(form.publish_all_ports, true);
});
