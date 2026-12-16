import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KEEP, formFromSpec, specFromForm, stableStringify, formKey, networkModeOptions, isPrimaryNetwork,
  applyImportedSpec, newEnvRow, newPortRow, newMountRow, newNetworkRow, newPairRow, newDeviceRow, newUlimitRow,
  isLockedLabel, splitList, ownsNetworkNamespace,
} from '../src/features/container-editor/editorForm.js';
import { richSpec } from './editor-fixtures.js';

test('a spec survives the trip through the form unchanged', () => {
  const spec = richSpec();
  assert.deepEqual(specFromForm(formFromSpec(spec)), spec);
});

test('the round trip holds for a minimal spec and for an empty one', () => {
  const minimal = {
    image: 'nginx', name: 'web', command: [], entrypoint: [], env: [], ports: [], expose: [], publish_all_ports: false,
    mounts: [], network_mode: 'default', networks: [], dns: [], extra_hosts: [], labels: {}, healthcheck: null,
    user: '', working_dir: '', hostname: '', domainname: '', restart_policy: 'no', restart_max_retries: 0,
    memory: 0, memory_swap: 0, cpu_shares: 0, nano_cpus: 0, pids_limit: 0, log_driver: '', log_options: {},
    read_only_rootfs: false, cap_add: [], cap_drop: [], privileged: false, security_opt: [], devices: [],
    ulimits: [], sysctls: {}, pid_mode: '', ipc_mode: '', init: null, tty: false, stdin_open: false,
    stop_signal: '', stop_timeout: null,
  };
  assert.deepEqual(specFromForm(formFromSpec(minimal)), minimal);
  const empty = specFromForm(formFromSpec(undefined));
  assert.equal(empty.image, '');
  assert.deepEqual(empty.env, []);
  assert.equal(empty.network_mode, 'default');
});

test('the form never holds a secret placeholder as a value', () => {
  const form = formFromSpec(richSpec());
  const secret = form.env.find((e) => e.key === 'DB_PASSWORD');
  assert.equal(secret.masked, true);
  assert.equal(secret.value, '', 'the input starts empty; the real value never reaches the browser');
  assert.deepEqual(specFromForm(form).env.find((e) => e.key === 'DB_PASSWORD'), { key: 'DB_PASSWORD', value: KEEP, secret_masked: true });

  secret.masked = false;
  secret.value = 'new-secret';
  assert.deepEqual(specFromForm(form).env.find((e) => e.key === 'DB_PASSWORD'), { key: 'DB_PASSWORD', value: 'new-secret' });
});

test('blank rows are ignored, rows with content are kept', () => {
  const form = formFromSpec(richSpec());
  form.env.push(newEnvRow());
  form.ports.push(newPortRow());
  form.mounts.push(newMountRow());
  form.networks.push(newNetworkRow());
  form.labels.push(newPairRow());
  form.log_options.push(newPairRow());
  form.sysctls.push(newPairRow());
  form.devices.push(newDeviceRow());
  form.devices[form.devices.length - 1].permissions = 'rwm';
  form.ulimits.push(newUlimitRow());
  assert.deepEqual(specFromForm(form), richSpec());

  const port = newPortRow();
  port.container_port = '443';
  form.ports.push(port);
  assert.deepEqual(specFromForm(form).ports.at(-1), { container_port: 443, protocol: 'tcp' });
});

test('options that do not apply to a mount type are not sent', () => {
  const form = formFromSpec(richSpec());
  const bind = form.mounts.find((m) => m.type === 'bind');
  bind.no_copy = true;
  bind.options = 'size=1m';
  bind.type = 'volume';
  bind.source = 'named';
  let m = specFromForm(form).mounts.find((x) => x.target === '/etc/app');
  assert.deepEqual(m, { type: 'volume', target: '/etc/app', source: 'named', read_only: true, no_copy: true });

  bind.type = 'tmpfs';
  m = specFromForm(form).mounts.find((x) => x.target === '/etc/app');
  assert.deepEqual(m, { type: 'tmpfs', target: '/etc/app', options: 'size=1m' }, 'a tmpfs takes only a target and options');

  bind.type = 'bind';
  m = specFromForm(form).mounts.find((x) => x.target === '/etc/app');
  assert.deepEqual(m, { type: 'bind', target: '/etc/app', source: 'named', read_only: true, propagation: 'rslave' });
});

test('network attachments are dropped for host and none, and come back with the mode', () => {
  const form = formFromSpec(richSpec());
  form.network_mode = 'host';
  assert.deepEqual(specFromForm(form).networks, []);
  assert.equal(specFromForm(form).network_mode, 'host');
  form.network_mode = 'web_default';
  assert.equal(specFromForm(form).networks.length, 2);
  assert.ok(ownsNetworkNamespace('default') && ownsNetworkNamespace('backend'));
  assert.ok(!ownsNetworkNamespace('host') && !ownsNetworkNamespace('none') && !ownsNetworkNamespace('container:db'));
});

test('healthcheck modes map to the spec and back', () => {
  const form = formFromSpec(richSpec());
  assert.equal(form.health.mode, 'custom');
  assert.equal(form.health.kind, 'shell');
  assert.equal(form.health.command, 'curl -f http://localhost/ || exit 1');

  form.health.kind = 'exec';
  form.health.command = 'curl -f "http://localhost/a b"';
  assert.deepEqual(specFromForm(form).healthcheck.test, ['CMD', 'curl', '-f', 'http://localhost/a b']);

  form.health.mode = 'none';
  assert.deepEqual(specFromForm(form).healthcheck, { test: ['NONE'] });
  assert.equal(formFromSpec({ healthcheck: { test: ['NONE'] } }).health.mode, 'none');

  form.health.mode = 'inherit';
  assert.equal(specFromForm(form).healthcheck, null);

  const timingOnly = formFromSpec({ healthcheck: { test: [], interval: '10s', retries: 2 } });
  assert.equal(timingOnly.health.mode, 'custom');
  assert.deepEqual(specFromForm(timingOnly).healthcheck, { test: [], interval: '10s', timeout: '', start_period: '', start_interval: '', retries: 2 });

  const exec = formFromSpec({ healthcheck: { test: ['CMD', 'pg_isready', '-U', 'a b'] } });
  assert.equal(exec.health.kind, 'exec');
  assert.equal(exec.health.command, "pg_isready -U 'a b'");
});

test('log options split into dedicated fields and the rest', () => {
  const form = formFromSpec(richSpec());
  assert.equal(form.log_max_size, '10m');
  assert.equal(form.log_max_file, '3');
  assert.deepEqual(form.log_options.map((r) => [r.key, r.value]), [['labels', 'team']]);
  form.log_max_size = '';
  assert.ok(!('max-size' in specFromForm(form).log_options));
});

test('units are normalised when read from the form', () => {
  const form = formFromSpec(richSpec());
  assert.equal(form.memory, '512m');
  assert.equal(form.memory_swap, '1g');
  assert.equal(form.cpus, '1.5');
  form.memory = '2G';
  form.cpus = '0.5';
  form.restart_policy = 'always';
  const spec = specFromForm(form);
  assert.equal(spec.memory, 2 * 1024 ** 3);
  assert.equal(spec.nano_cpus, 500000000);
  assert.equal(spec.restart_max_retries, 0, 'retries only apply to on-failure');
});

test('stableStringify ignores key order, formKey notices real changes', () => {
  assert.equal(stableStringify({ b: 1, a: [2, { d: 1, c: 2 }] }), stableStringify({ a: [2, { c: 2, d: 1 }], b: 1 }));
  assert.notEqual(stableStringify({ a: 1 }), stableStringify({ a: 2 }));
  assert.equal(stableStringify(undefined), 'null');

  const form = formFromSpec(richSpec());
  const key = formKey(form);
  assert.equal(formKey(formFromSpec(richSpec())), key, 'row ids do not matter');
  form.labels.reverse();
  assert.equal(formKey(form), key, 'label order does not matter');
  form.env.find((e) => e.key === 'LOG_LEVEL').value = 'debug';
  assert.notEqual(formKey(form), key);
});

test('network mode options follow the attachments', () => {
  const form = formFromSpec(richSpec());
  const values = networkModeOptions(form).map((o) => o.value);
  assert.deepEqual(values, ['default', 'host', 'none', 'backend', 'web_default']);

  form.network_mode = 'container:db';
  const odd = networkModeOptions(form).at(-1);
  assert.deepEqual(odd, { value: 'container:db', label: 'container:db', disabled: true });

  const f2 = formFromSpec(richSpec());
  assert.ok(isPrimaryNetwork(f2, f2.networks.find((n) => n.name === 'web_default')));
  assert.ok(!isPrimaryNetwork(f2, f2.networks.find((n) => n.name === 'backend')));
});

test('importing a docker run keeps the container name and replaces the rest', () => {
  const current = richSpec();
  const imported = { ...richSpec(), name: 'something-else', image: 'nginx:1.27', env: [{ key: 'A', value: 'b' }], ports: [] };
  const form = applyImportedSpec(current, imported);
  const spec = specFromForm(form);
  assert.equal(spec.name, 'web');
  assert.equal(spec.image, 'nginx:1.27');
  assert.deepEqual(spec.env, [{ key: 'A', value: 'b' }]);
  assert.deepEqual(spec.ports, []);
});

test('compose and swarm labels are locked, others are not', () => {
  assert.ok(isLockedLabel('com.docker.compose.project'));
  assert.ok(isLockedLabel('com.docker.swarm.service.id'));
  assert.ok(!isLockedLabel('com.example.team'));
  const form = formFromSpec({ labels: { 'com.docker.compose.project': 'shop', team: 'x' } });
  assert.deepEqual(form.labels.map((l) => [l.key, l.locked]), [['com.docker.compose.project', true], ['team', false]]);
});

test('splitList reads commas and whitespace', () => {
  assert.deepEqual(splitList('a, b  c,,d\n e'), ['a', 'b', 'c', 'd', 'e']);
  assert.deepEqual(splitList(''), []);
  assert.deepEqual(splitList(undefined), []);
});
