import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { defineComponent, h } from 'vue';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { admin, signIn, resetSession, byText, key, wrap, setValue, installRegistry, gate, held } from './_helpers.js';

// A policy feature contributes a panel that sets an approval id on the form.
const PolicyPanel = defineComponent({
  props: { form: Object },
  setup(props) {
    return () => h('button', { class: 'policy-panel', type: 'button', onClick: () => { props.form.approval_id = '42'; } }, `policy for ${props.form.name || 'unnamed'}`);
  },
});
installRegistry({
  './policy/index.js': { default: { slots: [{ slot: 'container-create-policy', component: PolicyPanel }] } },
});
const { default: ContainerCreateModal } = await import('../../../src/components/ContainerCreateModal.vue');

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetSession();
});

async function open(routes = { 'POST /api/containers/create': { status: 201, body: { id: 'abc' } } }) {
  signIn(admin);
  api = mockApi(routes);
  wrapper = mount(ContainerCreateModal, { attachTo: document.body });
  await flush();
}
const input = (id) => wrap(wrapper.element.querySelector(`#${id}`));
const launch = () => byText(wrapper.element, '.modal-actions button', 'Launch');
const error = () => wrapper.find('.create-error');
const tab = (label) => byText(wrapper.element, '[role="tab"]', label);
const fillBasics = async (name = 'web', image = 'nginx:alpine') => {
  await input('cc-name').setValue(name);
  await input('cc-image').setValue(image);
};
const row = (label) => [...wrapper.element.querySelectorAll(`[aria-label="${label}"]`)];
const submit = async () => {
  launch().element.click();
  await flush();
};

test('renders the dialog with five tabs, focuses the name, and keeps Launch disabled until name and image are set', async () => {
  const opener = document.createElement('button');
  document.body.appendChild(opener);
  opener.focus();
  await open();
  assert.equal(wrapper.get('[role="dialog"]').attributes('aria-labelledby'), 'create-container-title');
  assert.equal(wrapper.findAll('[role="tab"]').length, 5);
  assert.equal(document.activeElement, input('cc-name').element);
  assert.equal(launch().disabled, true);
  await input('cc-name').setValue('   ');
  await input('cc-image').setValue('nginx');
  assert.equal(launch().disabled, true, 'whitespace-only name is not enough');
  await input('cc-name').setValue('web');
  assert.equal(launch().disabled, false);
  assert.equal(error().exists(), false);
  wrapper.unmount();
  wrapper = null;
  assert.equal(document.activeElement, opener, 'focus returns to the opener');
  opener.remove();
});

test('quick-select chips fill the image', async () => {
  await open();
  await byText(wrapper.element, '.quick-chip', 'redis:7-alpine').trigger('click');
  assert.equal(input('cc-image').element.value, 'redis:7-alpine');
});

test('tabs switch panes and expose aria-selected', async () => {
  await open();
  assert.equal(tab('Basics').attributes('aria-selected'), 'true');
  await tab('Ports').trigger('click');
  assert.equal(tab('Ports').attributes('aria-selected'), 'true');
  assert.equal(tab('Basics').attributes('aria-selected'), 'false');
  const panes = wrapper.findAll('.tab-pane');
  assert.equal(panes[1].element.style.display === 'none', false);
  assert.equal(panes[0].element.style.display, 'none');
});

test('a full form posts the exact JSON payload, toasts, and emits created then close', async () => {
  const g = gate();
  await open({ 'POST /api/containers/create': held(g, { status: 201, body: { id: 'abc' } }) });
  await fillBasics('web', 'nginx:alpine');
  await input('cc-command').setValue('npm start');
  await byText(wrapper.element, 'button', 'Add Port Mapping').trigger('click');
  await byText(wrapper.element, 'button', 'Add Port Mapping').trigger('click');
  const hostPorts = row('Host port');
  const ctrPorts = row('Container port');
  setValue(hostPorts[0], '8080');
  setValue(ctrPorts[0], '80');
  setValue(ctrPorts[1], '53');
  row('Protocol')[1].value = 'udp';
  row('Protocol')[1].dispatchEvent(new Event('change', { bubbles: true }));
  await byText(wrapper.element, 'button', 'Add Environment Variable').trigger('click');
  setValue(row('Variable name')[0], ' NODE_ENV ');
  setValue(row('Variable value')[0], 'production');
  await byText(wrapper.element, 'button', 'Add Environment Variable').trigger('click');
  await byText(wrapper.element, 'button', 'Add Volume Mount').trigger('click');
  setValue(row('Host path or named volume')[0], 'data');
  setValue(row('Container mount point')[0], '/var/data');
  row('Mount mode')[0].value = 'ro';
  row('Mount mode')[0].dispatchEvent(new Event('change', { bubbles: true }));
  await input('cc-network').setValue('host');
  await input('cc-restart').setValue('always');
  await input('cc-memory').setValue('256');
  await input('cc-cpu').setValue('512');
  await wrapper.get('input[type="checkbox"]').setValue(false);

  launch().element.click();
  launch().element.click();
  await flush(1);
  assert.equal(launch().element.textContent.trim(), 'Launching...');
  assert.equal(launch().disabled, true);
  assert.equal(wrapper.get('.close-btn').element.disabled, true);
  assert.equal(byText(wrapper.element, '.modal-actions button', 'Cancel').disabled, true);
  await wrapper.get('.modal-overlay').trigger('click');
  key(wrapper.get('[role="dialog"]').element, 'Escape');
  assert.equal(wrapper.emitted('close'), undefined, 'cannot close while creating');
  g.release();
  await flush();

  const calls = api.callsTo('POST', '/api/containers/create');
  assert.equal(calls.length, 1, 'double click does not double-submit');
  assert.equal(calls[0].headers['content-type'], 'application/json');
  assert.deepEqual(calls[0].json, {
    name: 'web',
    image: 'nginx:alpine',
    command: 'npm start',
    ports: ['8080:80/tcp', '53/udp'],
    env: ['NODE_ENV=production'],
    volumes: ['data:/var/data:ro'],
    network: 'host',
    restart_policy: 'always',
    memory_mb: 256,
    cpu_shares: 512,
    start: false,
  });
  assert.equal(sharedState.toast.type, 'success');
  assert.equal(sharedState.toast.message, 'web was created.');
  assert.deepEqual(wrapper.emitted('created')[0], [{ id: 'abc' }]);
  assert.equal(wrapper.emitted('close').length, 1);
});

test('defaults: no optional parts means empty lists, bridge network and start=true', async () => {
  await open();
  await fillBasics('  api  ', ' redis ');
  await submit();
  assert.deepEqual(api.callsTo('POST', '/api/containers/create')[0].json, {
    name: 'api', image: 'redis', command: '', ports: [], env: [], volumes: [],
    network: 'bridge', restart_policy: 'unless-stopped', memory_mb: 0, cpu_shares: 0, start: true,
  });
});

test('blank dynamic rows are ignored; container-only ports are allowed', async () => {
  await open();
  await fillBasics();
  await tab('Ports').trigger('click');
  await byText(wrapper.element, 'button', 'Add Port Mapping').trigger('click');
  await byText(wrapper.element, 'button', 'Add Port Mapping').trigger('click');
  setValue(row('Container port')[1], '5432');
  await byText(wrapper.element, 'button', 'Add Environment Variable').trigger('click');
  await byText(wrapper.element, 'button', 'Add Volume Mount').trigger('click');
  await submit();
  const body = api.callsTo('POST', '/api/containers/create')[0].json;
  assert.deepEqual(body.ports, ['5432/tcp']);
  assert.deepEqual(body.env, []);
  assert.deepEqual(body.volumes, []);
});

test('removing rows drops them from the payload', async () => {
  await open();
  await fillBasics();
  await byText(wrapper.element, 'button', 'Add Environment Variable').trigger('click');
  await byText(wrapper.element, 'button', 'Add Environment Variable').trigger('click');
  setValue(row('Variable name')[0], 'A');
  setValue(row('Variable name')[1], 'B');
  await wrapper.findAll('button[aria-label="Remove variable"]')[0].trigger('click');
  await submit();
  assert.deepEqual(api.callsTo('POST', '/api/containers/create')[0].json.env, ['B=']);
});

const invalid = [
  ['name with a space', async () => fillBasics('my app'), 'Container name must not contain spaces or slashes.', 'Basics'],
  ['name with a slash', async () => fillBasics('a/b'), 'Container name must not contain spaces or slashes.', 'Basics'],
  ['non-numeric container port', async () => { await fillBasics(); await byText(wrapper.element, 'button', 'Add Port Mapping').trigger('click'); setValue(row('Container port')[0], 'http'); }, 'Container port "http" must be a number between 1 and 65535.', 'Ports'],
  ['port out of range', async () => { await fillBasics(); await byText(wrapper.element, 'button', 'Add Port Mapping').trigger('click'); setValue(row('Container port')[0], '70000'); }, 'Container port "70000" must be a number between 1 and 65535.', 'Ports'],
  ['bad host port', async () => { await fillBasics(); await byText(wrapper.element, 'button', 'Add Port Mapping').trigger('click'); setValue(row('Container port')[0], '80'); setValue(row('Host port')[0], '0'); }, 'Host port "0" must be a number between 1 and 65535.', 'Ports'],
  ['env value without a name', async () => { await fillBasics(); await byText(wrapper.element, 'button', 'Add Environment Variable').trigger('click'); setValue(row('Variable value')[0], 'x'); }, 'Every environment variable needs a name.', 'Environment'],
  ['env name containing =', async () => { await fillBasics(); await byText(wrapper.element, 'button', 'Add Environment Variable').trigger('click'); setValue(row('Variable name')[0], 'A=B'); }, 'Variable name "A=B" must not contain "=" or spaces.', 'Environment'],
  ['volume missing container path', async () => { await fillBasics(); await byText(wrapper.element, 'button', 'Add Volume Mount').trigger('click'); setValue(row('Host path or named volume')[0], 'data'); }, 'Each volume mount needs both a host path/volume and a container path.', 'Volumes'],
  ['relative mount point', async () => { await fillBasics(); await byText(wrapper.element, 'button', 'Add Volume Mount').trigger('click'); setValue(row('Host path or named volume')[0], 'data'); setValue(row('Container mount point')[0], 'data'); }, 'Container mount point "data" must be an absolute path.', 'Volumes'],
  ['negative memory', async () => { await fillBasics(); await input('cc-memory').setValue('-5'); }, 'Memory limit must be a whole number of MB (0 = unlimited).', 'Limits'],
  ['fractional cpu shares', async () => { await fillBasics(); await input('cc-cpu').setValue('1.5'); }, 'CPU shares must be a whole number (0 = default).', 'Limits'],
];
for (const [label, setup, message, tabLabel] of invalid) {
  test(`validation rejects ${label} without sending a request and jumps to the offending tab`, async () => {
    await open();
    await setup();
    await submit();
    assert.equal(error().text(), message);
    assert.equal(error().attributes('role'), 'alert');
    assert.equal(tab(tabLabel).attributes('aria-selected'), 'true');
    assert.equal(api.calls.length, 0);
    assert.equal(launch().disabled, false, 'form stays editable');
  });
}

test('fixing a validation problem clears the message and lets the request through', async () => {
  await open();
  await fillBasics('bad name');
  await submit();
  assert.ok(error().exists());
  await input('cc-name').setValue('good-name');
  await submit();
  assert.equal(error().exists(), false);
  assert.equal(api.callsTo('POST', '/api/containers/create').length, 1);
});

test('the policy slot can attach an approval id that is sent as a number', async () => {
  await open();
  await fillBasics('guarded');
  assert.match(wrapper.get('.policy-panel').text(), /policy for guarded/);
  await wrapper.get('.policy-panel').trigger('click');
  await submit();
  assert.equal(api.callsTo('POST', '/api/containers/create')[0].json.approval_id, 42);
});

test('server errors keep the dialog open and show the message; the form can be resubmitted', async () => {
  await open({ 'POST /api/containers/create': { status: 409, body: { error: 'name already in use' } } });
  await fillBasics();
  await submit();
  assert.equal(error().text(), 'name already in use');
  assert.equal(wrapper.emitted('created'), undefined);
  assert.equal(wrapper.emitted('close'), undefined);
  assert.equal(launch().disabled, false);

  api.restore();
  api = mockApi({ 'POST /api/containers/create': { status: 500, text: '<html>boom</html>' } });
  await submit();
  assert.equal(error().text(), 'Creation failed (HTTP 500)');

  api.restore();
  api = mockApi({ 'POST /api/containers/create': { status: 403, body: { error: 'Container creation is not permitted for your account' } } });
  await submit();
  assert.equal(error().text(), 'Container creation is not permitted for your account');

  api.restore();
  api = mockApi({ 'POST /api/containers/create': { networkError: true } });
  await submit();
  assert.equal(error().text(), 'Network error while creating the container. Please try again.');
  assert.equal(launch().disabled, false);
});

test('a 200 with a warning in the body is reported as an error toast but still closes', async () => {
  await open({ 'POST /api/containers/create': { body: { id: 'x', error: 'created, but could not start: port in use' } } });
  await fillBasics();
  await submit();
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'created, but could not start: port in use');
  assert.equal(wrapper.emitted('created').length, 1);
  assert.equal(wrapper.emitted('close').length, 1);
});

test('Cancel, the close button, Escape and a backdrop click emit close', async () => {
  await open();
  await wrapper.get('[role="dialog"]').trigger('click');
  assert.equal(wrapper.emitted('close'), undefined);
  await byText(wrapper.element, '.modal-actions button', 'Cancel').trigger('click');
  await wrapper.get('.close-btn').trigger('click');
  await wrapper.get('.modal-overlay').trigger('click');
  key(wrapper.get('[role="dialog"]').element, 'Escape');
  assert.equal(wrapper.emitted('close').length, 4);
  assert.equal(api.calls.length, 0, 'closing sends nothing');
});

test('Tab wraps from the last visible control to the first and Shift+Tab back', async () => {
  await open();
  const visible = [...wrapper.element.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled])')].filter((el) => el.offsetParent !== null);
  const last = visible.at(-1);
  last.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  last.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, visible[0]);
  const back = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true });
  visible[0].dispatchEvent(back);
  assert.equal(document.activeElement, last);
});
