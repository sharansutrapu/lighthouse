import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import SecuritySection from '../../../src/features/container-editor/sections/SecuritySection.vue';
import { flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, mountSection, press, setValue } from './_helpers.js';

let wrapper;
test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  resetDom();
});

function setup(options) {
  const mounted = mountSection(SecuritySection, options);
  wrapper = mounted.wrapper;
  return mounted;
}
const tagInput = (label) => $(`input[aria-label="${label}"]`);
const tagError = (label) => tagInput(label).closest('.ce-tags').querySelector('.ce-error')?.textContent ?? '';
const addTag = async (label, value) => {
  setValue(tagInput(label), value);
  press(tagInput(label), 'Enter');
  await flush();
};
const checkbox = (text) => $$('.ce-check').find((l) => l.textContent.includes(text)).querySelector('input');
const row = (kind, n) => $(`[role="group"][aria-label="${kind} ${n}"]`);

test('SecuritySection shows the current privileges, capabilities, devices, ulimits and sysctls', () => {
  setup();
  assert.equal(checkbox('Read-only root file system').checked, true);
  assert.equal(checkbox('Privileged mode').checked, false);
  assert.equal(byLabel('PID namespace').value, '');
  assert.equal(byLabel('IPC namespace').value, '');
  assert.deepEqual($$('.ce-tags[class] .ce-tag span').map((s) => s.textContent), ['NET_ADMIN', 'MKNOD', 'no-new-privileges:true']);
  assert.equal(byLabel('Host device', row('Device', 1)).value, '/dev/fuse');
  assert.equal(byLabel('Soft', row('Ulimit', 1)).value, '1024');
  assert.equal(byLabel('Hard', row('Ulimit', 1)).value, '4096');
  assert.equal(byLabel('Name', row('Sysctl', 1)).value, 'net.core.somaxconn');
});

test('SecuritySection lets an administrator turn on privileged mode, the host namespaces and devices', async () => {
  const { form } = setup({ canDanger: true });
  const privileged = checkbox('Privileged mode');
  assert.equal(privileged.disabled, false);
  setValue(privileged, true);
  setValue(byLabel('PID namespace'), 'host');
  setValue(byLabel('IPC namespace'), 'host');
  await flush();
  assert.equal(form.privileged, true);
  assert.equal(form.pid_mode, 'host');
  assert.equal(form.ipc_mode, 'host');
  assert.equal($('.ce-lock'), null);
  assert.equal(button('+ Add device').disabled, false);
});

test('SecuritySection locks privileged mode, host namespaces and new devices for non-administrators', async () => {
  const { form } = setup({ canDanger: false });
  assert.equal(checkbox('Privileged mode').disabled, true);
  assert.match($('#ce-privileged-note').textContent, /Only an administrator can turn this on\./);
  assert.equal(checkbox('Privileged mode').getAttribute('aria-describedby'), 'ce-privileged-note');

  const pidHost = $$('option', byLabel('PID namespace')).find((o) => o.value === 'host');
  const ipcHost = $$('option', byLabel('IPC namespace')).find((o) => o.value === 'host');
  assert.equal(pidHost.disabled, true);
  assert.match(pidHost.textContent, /Host \(administrators only\)/);
  assert.equal(ipcHost.disabled, true);
  assert.equal($$('option', byLabel('IPC namespace')).find((o) => o.value === 'private').disabled, false);

  assert.equal(button('+ Add device').disabled, true);
  assert.equal(byLabel('Host device', row('Device', 1)).disabled, true);
  assert.equal(byLabel('Permissions', row('Device', 1)).disabled, true);
  assert.match($('.ce-lock:not(#ce-privileged-note .ce-lock)').textContent, /Only an administrator can give a container access to host devices\./);

  button('Remove device 1').click();
  await flush();
  assert.equal(form.devices.length, 0, 'existing devices can still be removed');
  assert.equal(form.privileged, false);
});

test('SecuritySection lets a non-administrator switch off privileged mode or keep host namespaces they already have', async () => {
  const { form } = setup({ canDanger: false, spec: { privileged: true, pid_mode: 'host', ipc_mode: 'host' } });
  const privileged = checkbox('Privileged mode');
  assert.equal(privileged.disabled, false);
  assert.equal($$('option', byLabel('PID namespace')).find((o) => o.value === 'host').disabled, false);
  setValue(privileged, false);
  await flush();
  assert.equal(form.privileged, false);
});

test('SecuritySection shows another container\'s namespace as a fixed, unselectable choice', () => {
  setup({ spec: { pid_mode: 'container:db', ipc_mode: 'container:db' } });
  for (const label of ['PID namespace', 'IPC namespace']) {
    const option = $$('option', byLabel(label)).find((o) => o.value === 'container:db');
    assert.ok(option, label);
    assert.equal(option.disabled, true);
    assert.equal(byLabel(label).value, 'container:db');
  }
});

test('SecuritySection normalizes capability names and refuses unknown or duplicate ones', async () => {
  const { form } = setup({ canDanger: true });
  await addTag('Capabilities to add', 'cap_sys_time');
  assert.deepEqual(form.cap_add, ['NET_ADMIN', 'SYS_TIME']);

  await addTag('Capabilities to add', 'net_admin');
  assert.equal(tagError('Capabilities to add'), 'NET_ADMIN is already in the list.');

  await addTag('Capabilities to add', 'not a cap');
  assert.equal(tagError('Capabilities to add'), 'NOT A CAP is not a capability name.');

  await addTag('Capabilities to add', 'ALL');
  assert.deepEqual(form.cap_add, ['NET_ADMIN', 'SYS_TIME', 'ALL']);
  assert.equal(tagError('Capabilities to add'), '');
});

test('SecuritySection stops a non-administrator adding capabilities beyond Docker\'s defaults', async () => {
  const { form } = setup({ canDanger: false });
  await addTag('Capabilities to add', 'sys_admin');
  assert.equal(tagError('Capabilities to add'), "Only an administrator can add SYS_ADMIN: it goes beyond Docker's default capabilities.");
  assert.deepEqual(form.cap_add, ['NET_ADMIN']);

  await addTag('Capabilities to add', 'chown');
  assert.deepEqual(form.cap_add, ['NET_ADMIN', 'CHOWN'], 'a default capability is fine');
  assert.match($$('.ce-hint').map((h) => h.textContent).join(' '), /Only an administrator can add capabilities beyond Docker's default set\./);
});

test('SecuritySection highlights capabilities that need an administrator and lists suggestions', () => {
  setup({ canDanger: true });
  const chips = $$('.ce-tag');
  const net = chips.find((c) => c.textContent.includes('NET_ADMIN'));
  const mknod = chips.find((c) => c.textContent.includes('MKNOD'));
  assert.ok(net.classList.contains('ce-tag-danger'));
  assert.equal(mknod.classList.contains('ce-tag-danger'), false);
  const addList = tagInput('Capabilities to add').getAttribute('list');
  assert.ok($$(`#${CSS.escape(addList)} option`).some((o) => o.value === 'SYS_PTRACE'));
  const dropList = tagInput('Capabilities to drop').getAttribute('list');
  assert.ok($$(`#${CSS.escape(dropList)} option`).some((o) => o.value === 'ALL'));
});

test('SecuritySection validates dropped capabilities', async () => {
  const { form } = setup({ canDanger: false });
  await addTag('Capabilities to drop', 'all');
  assert.deepEqual(form.cap_drop, ['MKNOD', 'ALL']);
  await addTag('Capabilities to drop', '1bad');
  assert.equal(tagError('Capabilities to drop'), '1BAD is not a capability name.');
});

test('SecuritySection stops a non-administrator turning a protection off', async () => {
  const { form } = setup({ canDanger: false });
  await addTag('Security options', 'seccomp=unconfined');
  assert.equal(tagError('Security options'), 'Only an administrator can turn a protection off.');
  await addTag('Security options', 'label=disable');
  assert.equal(tagError('Security options'), 'Only an administrator can turn a protection off.');
  assert.deepEqual(form.security_opt, ['no-new-privileges:true']);

  await addTag('Security options', 'apparmor=my-profile');
  assert.deepEqual(form.security_opt, ['no-new-privileges:true', 'apparmor=my-profile']);
  assert.equal(tagError('Security options'), '');
});

test('SecuritySection lets an administrator add such options, shown as dangerous', async () => {
  const { form } = setup({ canDanger: true });
  await addTag('Security options', 'seccomp=unconfined');
  assert.deepEqual(form.security_opt, ['no-new-privileges:true', 'seccomp=unconfined']);
  const chip = $$('.ce-tag').find((c) => c.textContent.includes('seccomp=unconfined'));
  assert.ok(chip.classList.contains('ce-tag-danger'));
});

test('SecuritySection manages devices for administrators, with validation', async () => {
  const { form } = setup({ canDanger: true });
  button('+ Add device').click();
  await flush();
  assert.equal(form.devices.length, 2);
  assert.equal(form.devices[1].permissions, 'rwm');
  setValue(byLabel('Host device', row('Device', 2)), 'dev/null');
  await flush();
  assert.equal(row('Device', 2).querySelector('.ce-error').textContent, 'Use absolute paths without ":".');
  setValue(byLabel('Host device', row('Device', 2)), '/dev/null');
  setValue(byLabel('Permissions', row('Device', 2)), 'rx');
  await flush();
  assert.equal(row('Device', 2).querySelector('.ce-error').textContent, 'Use a combination of r, w and m.');
  setValue(byLabel('Permissions', row('Device', 2)), 'rw');
  await flush();
  assert.equal(row('Device', 2).querySelector('.ce-error'), null);

  button('Remove device 2').click();
  await flush();
  assert.equal(form.devices.length, 1);
});

test('SecuritySection manages ulimits with validation', async () => {
  const { form } = setup();
  button('+ Add limit').click();
  await flush();
  assert.equal(form.ulimits[1].name, 'nofile');
  setValue(byLabel('Soft', row('Ulimit', 2)), '10');
  setValue(byLabel('Hard', row('Ulimit', 2)), '20');
  await flush();
  assert.equal(row('Ulimit', 2).querySelector('.ce-error').textContent, 'nofile is set twice.');
  setValue(byLabel('Limit', row('Ulimit', 2)), 'nproc');
  await flush();
  assert.equal(row('Ulimit', 2).querySelector('.ce-error'), null);

  setValue(byLabel('Soft', row('Ulimit', 2)), '50');
  await flush();
  assert.match(row('Ulimit', 2).querySelector('.ce-error').textContent, /the soft limit cannot exceed the hard limit/);
  setValue(byLabel('Soft', row('Ulimit', 2)), 'abc');
  await flush();
  assert.match(row('Ulimit', 2).querySelector('.ce-error').textContent, /Use whole numbers/);

  button('Remove ulimit 2').click();
  await flush();
  assert.equal(form.ulimits.length, 1);
});

test('SecuritySection manages sysctls with validation', async () => {
  const { form } = setup();
  button('+ Add sysctl').click();
  await flush();
  setValue(byLabel('Name', row('Sysctl', 2)), 'net.core.somaxconn');
  await flush();
  assert.equal(row('Sysctl', 2).querySelector('.ce-error').textContent, 'net.core.somaxconn is defined twice.');
  setValue(byLabel('Name', row('Sysctl', 2)), 'Bad Name');
  await flush();
  assert.equal(row('Sysctl', 2).querySelector('.ce-error').textContent, 'That is not a valid sysctl name.');
  setValue(byLabel('Name', row('Sysctl', 2)), 'net.ipv4.ip_forward');
  setValue(byLabel('Value', row('Sysctl', 2)), '1');
  await flush();
  assert.equal(row('Sysctl', 2).querySelector('.ce-error'), null);
  assert.deepEqual([form.sysctls[1].key, form.sysctls[1].value], ['net.ipv4.ip_forward', '1']);
  button('Remove sysctl 1').click();
  await flush();
  assert.equal(form.sysctls.length, 1);
});

test('SecuritySection toggles the read-only root file system', async () => {
  const { form } = setup();
  setValue(checkbox('Read-only root file system'), false);
  await flush();
  assert.equal(form.read_only_rootfs, false);
});
