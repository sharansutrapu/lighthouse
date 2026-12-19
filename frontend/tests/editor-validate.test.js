import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateForm, errorCount, validateContainerName, dangerousSettings, introducedDangers, sensitiveBindReason,
  capNeedsAdmin, securityOptNeedsAdmin, normalizeCap, cleanPath, DEFAULT_CAPS,
} from '../src/features/container-editor/editorValidate.js';
import { formFromSpec, newEnvRow, newPortRow, newMountRow, newPairRow, newNetworkRow, newUlimitRow } from '../src/features/container-editor/editorForm.js';
import { richSpec } from './editor-fixtures.js';

const valid = () => formFromSpec(richSpec());

test('a form built from a real spec is valid', () => {
  assert.deepEqual(validateForm(valid()), {});
  assert.equal(errorCount({}), 0);
});

test('names follow Docker rules', () => {
  assert.equal(validateContainerName('web'), '');
  assert.equal(validateContainerName('web-1.v2_x'), '');
  assert.equal(validateContainerName('a1'), '');
  for (const bad of ['', '  ', 'a', '-web', '.web', '../etc', 'has space', 'semi;colon', 'ünïcode', 'x'.repeat(129), 'new\nline']) {
    assert.notEqual(validateContainerName(bad), '', JSON.stringify(bad));
  }
  const form = valid();
  form.name = 'bad name';
  assert.ok(validateForm(form).name);
});

// Each case changes one thing in a valid form and names the field that must complain.
const bad = [
  ['image is required', (f) => { f.image = ' '; }, 'image'],
  ['image with spaces', (f) => { f.image = 'nginx latest'; }, 'image'],
  ['unterminated quote in the command', (f) => { f.command = "sh -c 'oops"; }, 'command'],
  ['unterminated quote in the entrypoint', (f) => { f.entrypoint = 'a "b'; }, 'entrypoint'],
  ['bad user', (f) => { f.user = 'a b'; }, 'user'],
  ['relative working dir', (f) => { f.working_dir = 'app'; }, 'working_dir'],
  ['stop timeout out of range', (f) => { f.stop_timeout = '4000'; }, 'stop_timeout'],
  ['stop signal', (f) => { f.stop_signal = 'sig term'; }, 'stop_signal'],
  ['env name with =', (f) => { f.env.push({ ...newEnvRow(), key: 'A=B', value: 'x' }); }, 'env.3.key'],
  ['env name with a space', (f) => { f.env.push({ ...newEnvRow(), key: 'MY VAR', value: 'x' }); }, 'env.3.key'],
  ['env value without a name', (f) => { f.env.push({ ...newEnvRow(), key: '', value: 'x' }); }, 'env.3.key'],
  ['env defined twice', (f) => { f.env.push({ ...newEnvRow(), key: 'LOG_LEVEL', value: 'x' }); }, 'env.3.key'],
  ['container port 0', (f) => { f.ports.push({ ...newPortRow(), container_port: '0', host_port: '9' }); }, 'ports.2.container_port'],
  ['container port too large', (f) => { f.ports.push({ ...newPortRow(), container_port: '70000' }); }, 'ports.2.container_port'],
  ['container port is text', (f) => { f.ports.push({ ...newPortRow(), container_port: 'http' }); }, 'ports.2.container_port'],
  ['host port too large', (f) => { f.ports.push({ ...newPortRow(), container_port: '81', host_port: '99999' }); }, 'ports.2.host_port'],
  ['host ip', (f) => { f.ports.push({ ...newPortRow(), container_port: '81', host_ip: 'localhost' }); }, 'ports.2.host_ip'],
  ['published twice', (f) => { f.ports.push({ ...newPortRow(), container_port: '81', host_ip: '127.0.0.1', host_port: '8080' }); }, 'ports.2.host_port'],
  ['exposed port', (f) => { f.expose.push('http'); }, 'expose.1'],
  ['mount target relative', (f) => { f.mounts.push({ ...newMountRow(), target: 'data2' }); }, 'mounts.4.target'],
  ['mount target is /', (f) => { f.mounts.push({ ...newMountRow(), target: '/' }); }, 'mounts.4.target'],
  ['mount target with a colon', (f) => { f.mounts.push({ ...newMountRow(), target: '/a:b' }); }, 'mounts.4.target'],
  ['mounted twice', (f) => { f.mounts.push({ ...newMountRow(), target: '/data' }); }, 'mounts.4.target'],
  ['bind source relative', (f) => { f.mounts.push({ ...newMountRow(), type: 'bind', source: './x', target: '/x' }); }, 'mounts.4.source'],
  ['volume name', (f) => { f.mounts.push({ ...newMountRow(), type: 'volume', source: 'bad name', target: '/x' }); }, 'mounts.4.source'],
  ['tmpfs options', (f) => { f.mounts.push({ ...newMountRow(), type: 'tmpfs', target: '/x', options: 'size=1m;rm' }); }, 'mounts.4.options'],
  ['network name', (f) => { f.networks.push({ ...newNetworkRow(), name: 'bad name' }); }, 'networks.2.name'],
  ['network attached twice', (f) => { f.networks.push({ ...newNetworkRow(), name: 'backend' }); }, 'networks.2.name'],
  ['alias', (f) => { f.networks[0].aliases = 'ok, -bad'; }, 'networks.0.aliases'],
  ['ipv4', (f) => { f.networks[0].ipv4 = '172.20.0.300'; }, 'networks.0.ipv4'],
  ['ipv6', (f) => { f.networks[0].ipv6 = '172.20.0.1'; }, 'networks.0.ipv6'],
  ['aliases on the default bridge', (f) => { f.networks.push({ ...newNetworkRow(), name: 'bridge', aliases: 'x' }); }, 'networks.2.name'],
  ['dns', (f) => { f.dns.push('dns.example.com'); }, 'dns.1'],
  ['extra host', (f) => { f.extra_hosts.push('nonsense'); }, 'extra_hosts.1'],
  ['label without a name', (f) => { f.labels.push({ ...newPairRow(), value: 'v' }); }, 'labels.2.key'],
  ['label defined twice', (f) => { f.labels.push({ ...newPairRow(), key: 'owner', value: 'v' }); }, 'labels.2.key'],
  ['health duration', (f) => { f.health.interval = 'soon'; }, 'health.interval'],
  ['health duration too long', (f) => { f.health.timeout = '25h'; }, 'health.timeout'],
  ['health retries', (f) => { f.health.retries = '-2'; }, 'health.retries'],
  ['health exec quote', (f) => { f.health.kind = 'exec'; f.health.command = 'a "b'; }, 'health.command'],
  ['restart retries', (f) => { f.restart_max_retries = 'many'; }, 'restart_max_retries'],
  ['memory text', (f) => { f.memory = 'lots'; }, 'memory'],
  ['memory under 6 MiB', (f) => { f.memory = '4m'; }, 'memory'],
  ['swap without a memory limit', (f) => { f.memory = ''; f.memory_swap = '1g'; }, 'memory_swap'],
  ['swap below memory', (f) => { f.memory_swap = '256m'; }, 'memory_swap'],
  ['cpus', (f) => { f.cpus = 'two'; }, 'cpus'],
  ['cpu shares 1', (f) => { f.cpu_shares = '1'; }, 'cpu_shares'],
  ['cpu shares text', (f) => { f.cpu_shares = 'x'; }, 'cpu_shares'],
  ['pids limit', (f) => { f.pids_limit = '1.5'; }, 'pids_limit'],
  ['log driver', (f) => { f.log_driver = 'Json File'; }, 'log_driver'],
  ['log max-size', (f) => { f.log_max_size = 'ten'; }, 'log_max_size'],
  ['log max-file zero', (f) => { f.log_max_file = '0'; }, 'log_max_file'],
  ['log option repeats max-size', (f) => { f.log_options.push({ ...newPairRow(), key: 'max-size', value: '1m' }); }, 'log_options.1.key'],
  ['capability', (f) => { f.cap_add.push('net admin'); }, 'cap_add.1'],
  ['device path', (f) => { f.devices[0].host_path = 'dev/fuse'; }, 'devices.0.host_path'],
  ['device permissions', (f) => { f.devices[0].permissions = 'rwx'; }, 'devices.0.permissions'],
  ['ulimit name', (f) => { f.ulimits.push({ ...newUlimitRow(), name: 'bogus', soft: '1', hard: '2' }); }, 'ulimits.1.name'],
  ['ulimit twice', (f) => { f.ulimits.push({ ...newUlimitRow(), name: 'nofile', soft: '1', hard: '2' }); }, 'ulimits.1.name'],
  ['ulimit soft above hard', (f) => { f.ulimits[0].soft = '9000'; }, 'ulimits.0.soft'],
  ['sysctl name', (f) => { f.sysctls.push({ ...newPairRow(), key: 'Bad Key', value: '1' }); }, 'sysctls.1.key'],
  ['pid mode', (f) => { f.pid_mode = 'private'; }, 'pid_mode'],
  ['ipc mode', (f) => { f.ipc_mode = 'sometimes'; }, 'ipc_mode'],
];

for (const [name, mutate, field] of bad) {
  test(`validation: ${name}`, () => {
    const form = valid();
    mutate(form);
    const errors = validateForm(form);
    assert.ok(field in errors, `expected an error for ${field}, got ${JSON.stringify(errors)}`);
    assert.ok(errors[field].length > 0);
  });
}

test('untouched blank rows are not errors', () => {
  const form = valid();
  form.env.push(newEnvRow());
  form.ports.push(newPortRow());
  form.mounts.push(newMountRow());
  form.networks.push(newNetworkRow());
  form.labels.push(newPairRow());
  form.sysctls.push(newPairRow());
  form.ulimits.push(newUlimitRow());
  assert.deepEqual(validateForm(form), {});
});

test('networks are not validated while the mode has no attachments', () => {
  const form = valid();
  form.networks.push({ ...newNetworkRow(), name: 'bad name' });
  form.network_mode = 'host';
  assert.equal(validateForm(form)['networks.2.name'], undefined);
});

test('DNS servers and extra hosts are still checked when the mode has no attachments', () => {
  const form = valid();
  form.network_mode = 'host';
  form.dns.push('not-an-ip');
  form.extra_hosts.push('nonsense');
  const errors = validateForm(form);
  assert.ok(errors['dns.1']);
  assert.ok(errors['extra_hosts.1']);
});

test('masked secrets are never validated as text', () => {
  const form = valid();
  form.env.find((e) => e.key === 'DB_PASSWORD').value = '';
  assert.deepEqual(validateForm(form), {});
});

test('hostile text in many fields is reported, not accepted', () => {
  const form = valid();
  form.image = '$(touch /tmp/x)';
  form.name = '../../etc/passwd';
  form.working_dir = '/app\nrm -rf /';
  form.mounts.push({ ...newMountRow(), type: 'bind', source: '/etc\0/shadow', target: '/x' });
  const errors = validateForm(form);
  for (const field of ['image', 'name', 'working_dir', 'mounts.4.source']) assert.ok(field in errors, field);
});

// ─── dangerous settings (mirrors the server) ─────────────────────────────────

const keys = (spec) => dangerousSettings(spec).map((d) => d.key);

test('dangerous settings are found in every place the server looks', () => {
  assert.deepEqual(keys(richSpec()), ['cap_add:NET_ADMIN', `device:/dev/fuse:/dev/fuse:rwm`]);
  assert.deepEqual(keys({ privileged: true }), ['privileged']);
  assert.deepEqual(keys({ network_mode: 'host', pid_mode: 'host', ipc_mode: 'host' }), ['ipc_mode:host', 'network_mode:host', 'pid_mode:host']);
  assert.deepEqual(keys({ cap_add: ['CHOWN', 'SYS_ADMIN', 'NET_BIND_SERVICE'] }), ['cap_add:SYS_ADMIN']);
  assert.deepEqual(keys({ security_opt: ['no-new-privileges:true', 'seccomp=unconfined', 'label=disable', 'apparmor:unconfined'] }),
    ['security_opt:apparmor:unconfined', 'security_opt:label=disable', 'security_opt:seccomp=unconfined']);
  assert.deepEqual(keys({}), []);
  assert.deepEqual(keys(null), []);
});

test('sensitive host paths', () => {
  for (const p of ['/', '//', '/var/run/docker.sock', '/run/docker.sock', '/var/run', '/run', '/var', '/var/run/../run/docker.sock', '/data/../var/run/docker.sock', '/opt/docker.sock']) {
    assert.notEqual(sensitiveBindReason(p), '', p);
  }
  for (const p of ['/srv/app', '/var/lib/app', '/home/me', '/var/log']) assert.equal(sensitiveBindReason(p), '', p);
  assert.equal(cleanPath('/a/./b/../c//d'), '/a/c/d');
  assert.equal(keys({ mounts: [{ type: 'bind', source: '/var/run/docker.sock', target: '/sock' }, { type: 'volume', source: '/', target: '/v' }] }).length, 1,
    'only bind mounts count');
});

test('only new or changed dangers count as introduced', () => {
  const before = { privileged: true, cap_add: ['SYS_ADMIN'] };
  assert.deepEqual(introducedDangers(before, { ...before, tty: true }), [], 'an unrelated edit introduces nothing');
  assert.deepEqual(introducedDangers(before, { privileged: false, cap_add: [] }), [], 'removing a danger is always fine');
  assert.deepEqual(introducedDangers({}, { privileged: true }).map((d) => d.key), ['privileged']);
  assert.deepEqual(introducedDangers(before, { ...before, cap_add: ['SYS_ADMIN', 'NET_ADMIN'] }).map((d) => d.key), ['cap_add:NET_ADMIN']);
  assert.deepEqual(introducedDangers({ devices: [{ host_path: '/dev/a', container_path: '/dev/a', permissions: 'r' }] },
    { devices: [{ host_path: '/dev/a', container_path: '/dev/a', permissions: 'rwm' }] }).length, 1, 'changing a device counts as new');
  assert.ok(introducedDangers({}, { privileged: true })[0].reason.length > 0);
});

test('capabilities are normalised and graded', () => {
  assert.equal(normalizeCap(' cap_net_admin '), 'NET_ADMIN');
  assert.equal(normalizeCap('net_raw'), 'NET_RAW');
  assert.ok(capNeedsAdmin('SYS_ADMIN') && capNeedsAdmin('cap_sys_ptrace'));
  assert.ok(!capNeedsAdmin('net_bind_service') && !capNeedsAdmin('CAP_CHOWN'));
  assert.equal(DEFAULT_CAPS.length, 14);
  assert.ok(securityOptNeedsAdmin('seccomp=unconfined') && securityOptNeedsAdmin('LABEL=disable'));
  assert.ok(!securityOptNeedsAdmin('no-new-privileges:true'));
});
