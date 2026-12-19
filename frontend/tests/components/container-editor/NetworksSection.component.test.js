import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import NetworksSection from '../../../src/features/container-editor/sections/NetworksSection.vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, mountSection, press, setValue, signIn, signOut } from './_helpers.js';

let wrapper;
let api;

function setup({ networks = { body: [{ Name: 'web_default' }, { Name: 'backend' }] }, ...options } = {}) {
  signIn();
  api = mockApi({ 'GET /api/networks': networks });
  const mounted = mountSection(NetworksSection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

const row = (n) => $(`[role="group"][aria-label="Network ${n}"]`);
const field = (n, label) => byLabel(label, row(n));
const rowErrors = (n) => [...row(n).querySelectorAll('.ce-error')].map((e) => e.textContent);
const modeSelect = () => byLabel('Network mode');
const tagInput = (label) => $(`input[aria-label="${label}"]`);
const datalistValues = () => $$('datalist#ce-network-names option').map((o) => o.value);

test('NetworksSection renders the mode, attached networks and their settings', async () => {
  setup();
  await flush();
  assert.equal(modeSelect().value, 'web_default');
  assert.deepEqual($$('option', modeSelect()).map((o) => o.value), ['default', 'host', 'none', 'backend', 'web_default']);
  assert.equal($$('[role="group"]').length, 2);
  assert.equal(field(1, 'Network').value, 'backend');
  assert.equal(field(1, 'Aliases').value, 'api, web-api');
  assert.equal(field(1, 'IPv4 address').value, '172.20.0.10');
  assert.equal($$('.ce-tag span').map((s) => s.textContent).join(','), '1.1.1.1,db.internal:10.0.0.5');
});

test('NetworksSection loads the existing network names once as suggestions, sorted and de-duplicated', async () => {
  setup({ networks: { body: { Items: [{ Name: 'zeta' }, { name: 'alpha' }, { Name: 'alpha' }, { Name: '' }, {}] } } });
  await flush();
  assert.deepEqual(datalistValues(), ['alpha', 'zeta']);
  assert.equal(field(1, 'Network').getAttribute('list'), 'ce-network-names');
  assert.equal(api.callsTo('GET', '/api/networks').length, 1);
  assert.equal(api.callsTo('GET', '/api/networks')[0].headers.authorization.startsWith('Bearer '), true);
});

test('NetworksSection accepts the lower-case items shape too', async () => {
  setup({ networks: { body: { items: [{ name: 'only' }] } } });
  await flush();
  assert.deepEqual(datalistValues(), ['only']);
});

test('NetworksSection works without suggestions when the network list cannot be loaded (403, 401, 500, offline)', async () => {
  for (const networks of [{ status: 403, body: { error: 'forbidden' } }, { status: 401, body: { error: 'expired' } }, { status: 500, body: {} }, { networkError: true }]) {
    setup({ networks });
    await flush();
    assert.equal($('datalist#ce-network-names'), null);
    assert.equal(field(1, 'Network').getAttribute('list'), null);
    assert.equal($$('.ce-error').length, 0, 'a failed suggestion lookup is not shown as an error');
    assert.equal($$('[role="group"]').length, 2, 'the form is still usable');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('NetworksSection keeps the primary network in place and explains why', async () => {
  const { form } = setup();
  await flush();
  assert.equal(field(2, 'Network').disabled, true);
  assert.match(row(2).textContent, /Primary network/);
  const remove = button('Remove network 2');
  assert.equal(remove.disabled, true);
  assert.equal(remove.title, 'This is the primary network. Choose another network mode first.');
  remove.click();
  await flush();
  assert.equal(form.networks.length, 2);

  button('Remove network 1').click();
  await flush();
  assert.deepEqual(form.networks.map((n) => n.name), ['web_default']);
});

test('NetworksSection attaches another network', async () => {
  const { form } = setup();
  await flush();
  button('+ Attach network').click();
  await flush();
  assert.equal(form.networks.length, 3);
  setValue(field(3, 'Network'), 'monitoring');
  setValue(field(3, 'Aliases'), 'metrics');
  await flush();
  assert.equal(form.networks[2].name, 'monitoring');
  assert.deepEqual(rowErrors(3), []);
});

test('NetworksSection validates names, aliases and addresses', async () => {
  setup();
  await flush();
  setValue(field(1, 'Network'), 'web_default');
  await flush();
  assert.deepEqual(rowErrors(2), ['web_default is attached twice.']);
  setValue(field(1, 'Network'), '');
  await flush();
  assert.deepEqual(rowErrors(1), ['Use a network name.']);
  setValue(field(1, 'Network'), 'backend');
  await flush();

  setValue(field(1, 'Aliases'), 'good, -bad-');
  await flush();
  assert.deepEqual(rowErrors(1), ['"-bad-" is not a valid DNS alias.']);
  setValue(field(1, 'Aliases'), 'api web-api');
  await flush();
  assert.deepEqual(rowErrors(1), []);

  setValue(field(1, 'IPv4 address'), '300.1.1.1');
  setValue(field(1, 'IPv6 address'), 'nope');
  await flush();
  assert.deepEqual(rowErrors(1), ['That is not a valid IPv4 address.', 'That is not a valid IPv6 address.']);
  assert.equal(field(1, 'IPv4 address').getAttribute('aria-invalid'), 'true');
  setValue(field(1, 'IPv4 address'), '10.0.0.2');
  setValue(field(1, 'IPv6 address'), 'fd00::2');
  await flush();
  assert.deepEqual(rowErrors(1), []);

  setValue(field(1, 'Network'), 'bridge');
  await flush();
  assert.match(rowErrors(1)[0], /need a user-defined network, not the default bridge/);
});

test('NetworksSection hides the network list for host mode and says why', async () => {
  const { form } = setup();
  await flush();
  setValue(modeSelect(), 'host');
  await flush();
  assert.equal(form.network_mode, 'host');
  assert.equal($$('[role="group"]').length, 0);
  assert.match($('.ce-hint[style]').textContent, /Networks cannot be attached while the network mode is host, none or another container's\./);
  setValue(modeSelect(), 'none');
  await flush();
  assert.equal($$('[role="group"]').length, 0);
  setValue(modeSelect(), 'backend');
  await flush();
  assert.equal($$('[role="group"]').length, 2);
});

test('NetworksSection keeps a container:<name> mode visible but not selectable', async () => {
  setup({ spec: { network_mode: 'container:db', networks: [] } });
  await flush();
  const option = $$('option', modeSelect()).find((o) => o.value === 'container:db');
  assert.ok(option);
  assert.equal(option.disabled, true);
  assert.equal(modeSelect().value, 'container:db');
});

test('NetworksSection restricts host networking to administrators', async () => {
  setup({ canDanger: false });
  await flush();
  const host = $$('option', modeSelect()).find((o) => o.value === 'host');
  assert.equal(host.disabled, true);
  assert.match(host.textContent, /Host network \(administrators only\)/);
  assert.match($('.ce-hint').textContent, /Host networking is only available to administrators\./);
  assert.equal($$('option', modeSelect()).find((o) => o.value === 'none').disabled, false);
  wrapper.unmount();

  setup({ canDanger: true });
  await flush();
  assert.equal($$('option', modeSelect()).find((o) => o.value === 'host').disabled, false);
  assert.doesNotMatch($('.ce-field .ce-hint')?.textContent ?? '', /only available to administrators/);
  wrapper.unmount();

  setup({ canDanger: false, spec: { network_mode: 'host', networks: [] } });
  await flush();
  assert.equal($$('option', modeSelect()).find((o) => o.value === 'host').disabled, false, 'a container already on the host network can stay there');
});

test('NetworksSection edits DNS servers and extra hosts with validation', async () => {
  const { form } = setup();
  await flush();
  setValue(tagInput('DNS servers'), '8.8.8.8');
  press(tagInput('DNS servers'), 'Enter');
  await flush();
  assert.deepEqual(form.dns, ['1.1.1.1', '8.8.8.8']);

  setValue(tagInput('DNS servers'), 'dns.example.com');
  press(tagInput('DNS servers'), 'Enter');
  await flush();
  assert.equal($$('.ce-tags .ce-error').map((e) => e.textContent)[0], 'Enter an IP address.');
  assert.deepEqual(form.dns, ['1.1.1.1', '8.8.8.8']);

  setValue(tagInput('Extra hosts'), 'db2:10.0.0.6');
  press(tagInput('Extra hosts'), 'Enter');
  setValue(tagInput('Extra hosts'), 'gw:host-gateway');
  await flush();
  press(tagInput('Extra hosts'), 'Enter');
  await flush();
  assert.deepEqual(form.extra_hosts, ['db.internal:10.0.0.5', 'db2:10.0.0.6', 'gw:host-gateway']);

  setValue(tagInput('Extra hosts'), 'no-colon');
  press(tagInput('Extra hosts'), 'Enter');
  await flush();
  assert.match($$('.ce-tags .ce-error').map((e) => e.textContent).join('|'), /Use name:ip, for example db\.internal:10\.0\.0\.5\./);
  assert.equal(form.extra_hosts.length, 3);

  button('Remove 1.1.1.1').click();
  await flush();
  assert.deepEqual(form.dns, ['8.8.8.8']);
});
