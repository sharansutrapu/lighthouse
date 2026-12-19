import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_TABLE_PREFS,
  containerKey,
  extractHealthStatus,
  extractIPAddress,
  extractPortsSummary,
  extractStackName,
  groupContainersByStack,
  loadTablePrefs,
  planBulkAction,
  saveTablePrefs,
  sortContainers,
} from '../src/features/ux/containerTableHelpers.js';

test('containerKey falls back from node to the given default to "local", and from id to name', () => {
  assert.equal(containerKey({ id: 'a', node_id: 'n1' }), 'n1:a');
  assert.equal(containerKey({ name: 'web' }), 'local:web');
  assert.equal(containerKey({ name: 'web' }, 'hub'), 'hub:web');
  assert.equal(containerKey({ name: 'web' }, ''), 'local:web');
  assert.equal(containerKey(null), 'local:');
  assert.equal(containerKey({}), 'local:');
});

test('extractHealthStatus reads health before status and defaults to None', () => {
  assert.equal(extractHealthStatus({ health: 'starting' }).label, 'Starting');
  assert.equal(extractHealthStatus({ health: 'healthy', status: 'Up (unhealthy)' }).label, 'Healthy');
  assert.deepEqual(extractHealthStatus({ status: 'Exited (0)' }), { label: 'None', tone: 'muted' });
  assert.deepEqual(extractHealthStatus(null), { label: 'None', tone: 'muted' });
  assert.deepEqual(extractHealthStatus({}), { label: 'None', tone: 'muted' });
});

test('extractPortsSummary formats the ports array, with a tcp default protocol', () => {
  assert.equal(extractPortsSummary(null), '—');
  assert.equal(extractPortsSummary({ ports: [] }), '—');
  assert.equal(extractPortsSummary({ ports: [{ PublicPort: 8080, PrivatePort: 80, Type: 'tcp' }] }), '8080→80/tcp');
  assert.equal(extractPortsSummary({ ports: [{ PublicPort: 53, PrivatePort: 53 }] }), '53→53/tcp');
  assert.equal(extractPortsSummary({ ports: [{ PrivatePort: 5353, Type: 'udp' }, { PrivatePort: 9000 }] }), '5353/udp, 9000/tcp');
  assert.equal(extractPortsSummary({ ports: [null, {}, { PublicPort: 1 }] }), '—', 'entries without a private port are ignored');
});

test('extractPortsSummary de-duplicates and shows "+N" beyond two entries', () => {
  const ports = [80, 81, 82, 83].map((p) => ({ PrivatePort: p }));
  assert.equal(extractPortsSummary({ ports }), '80/tcp, 81/tcp +2');
  assert.equal(extractPortsSummary({ ports: [...ports.slice(0, 2), ...ports.slice(0, 2)] }), '80/tcp, 81/tcp');
});

test('extractPortsSummary reads the inspect-style Ports map when there is no ports array', () => {
  const summary = extractPortsSummary({
    networks: {
      Ports: {
        '80/tcp': [{ HostPort: '8080' }, { HostIp: '0.0.0.0' }],
        '443/tcp': null,
        '53/udp': [],
      },
    },
  });
  assert.equal(summary, '8080→80/tcp, 443/tcp +1');
  assert.equal(extractPortsSummary({ networks: { Ports: 'nope' } }), '—');
  assert.equal(extractPortsSummary({ networks: {} }), '—');
  assert.equal(extractPortsSummary({ ports: 'x', networks: { Ports: { '1/tcp': null } } }), '1/tcp', 'a non-array ports field falls through to the Ports map');
});

test('extractIPAddress prefers the flat ip, then IPAddress, then the first network with one', () => {
  assert.equal(extractIPAddress(null), '—');
  assert.equal(extractIPAddress({ ip: '10.0.0.5', networks: { IPAddress: '1.1.1.1' } }), '10.0.0.5');
  assert.equal(extractIPAddress({ networks: { IPAddress: '172.17.0.2' } }), '172.17.0.2');
  assert.equal(extractIPAddress({ networks: { Networks: { a: {}, b: null, c: { IPAddress: '10.1.0.9' } } } }), '10.1.0.9');
  assert.equal(extractIPAddress({ networks: { Networks: { a: {} } } }), '—');
  assert.equal(extractIPAddress({ networks: { Networks: 'x' } }), '—');
  assert.equal(extractIPAddress({ networks: 'x' }), '—');
  assert.equal(extractIPAddress({}), '—');
});

test('extractStackName uses the compose label, then project, then stack, trimmed', () => {
  assert.equal(extractStackName(null), '');
  assert.equal(extractStackName({}), '');
  assert.equal(extractStackName({ labels: { 'com.docker.compose.project': ' shop ' }, project: 'x' }), 'shop');
  assert.equal(extractStackName({ project: 'proj', stack: 'x' }), 'proj');
  assert.equal(extractStackName({ stack: 'st' }), 'st');
});

const names = (list) => list.map((c) => c.name);

test('sortContainers: platform containers first, then by the chosen key, ties broken by name', () => {
  const list = [
    { name: 'b', is_platform: false, node_id: 'n2', image: 'redis', created: 30, status: 'Up', state: 'running' },
    { name: 'a', is_platform: false, node_id: 'n1', image: 'nginx', created: 10, status: 'Exited', state: 'exited' },
    { name: 'plat', is_platform: true, node_id: 'z', image: 'zz', created: 99, status: 'Up', state: 'running' },
    { name: 'c', node_id: 'n1', image: 'nginx', created: 20, status: 'Up (healthy)', state: 'running' },
  ];
  assert.deepEqual(names(sortContainers(list, 'name')), ['plat', 'a', 'b', 'c']);
  assert.deepEqual(names(sortContainers(list, 'name', 'desc')), ['plat', 'c', 'b', 'a']);
  assert.deepEqual(names(sortContainers(list, 'node')), ['plat', 'a', 'c', 'b']);
  assert.deepEqual(names(sortContainers(list, 'image')), ['plat', 'a', 'c', 'b']);
  assert.deepEqual(names(sortContainers(list, 'created')), ['plat', 'a', 'c', 'b']);
  assert.deepEqual(names(sortContainers(list, 'created', 'desc')), ['plat', 'b', 'c', 'a']);
  assert.deepEqual(names(sortContainers(list, 'status')), ['plat', 'a', 'b', 'c']);
  assert.deepEqual(names(sortContainers(list, 'state')), ['plat', 'a', 'b', 'c']);
  assert.deepEqual(names(sortContainers(list, 'health')), ['plat', 'c', 'a', 'b']);
  assert.deepEqual(names(sortContainers(list, 'bogus-key')), ['plat', 'a', 'b', 'c'], 'unknown keys sort by name');
  const ips = [{ name: 'x', ip: '10.0.0.10' }, { name: 'y', ip: '10.0.0.2' }, { name: 'z' }];
  assert.deepEqual(names(sortContainers(ips, 'ip')), ['z', 'y', 'x'], 'a missing address ("—") sorts before digits');
});

test('sortContainers does not mutate its input and tolerates a missing list or created time', () => {
  const list = [{ name: 'b' }, { name: 'a', created: 'x' }];
  const copy = [...list];
  sortContainers(list, 'created');
  assert.deepEqual(list, copy);
  assert.deepEqual(sortContainers(null), []);
  assert.deepEqual(names(sortContainers([{ name: 'a' }, { name: 'b', is_platform: true }])), ['b', 'a']);
});

test('groupContainersByStack groups by stack, standalone last, stacks alphabetical', () => {
  const groups = groupContainersByStack([
    { name: 'solo' },
    { name: 'w1', project: 'web' },
    { name: 'a1', stack: 'alpha' },
    { name: 'w2', project: 'web' },
    { name: 'solo2', labels: {} },
  ]);
  assert.deepEqual(groups.map((g) => [g.stack, g.isStandalone, names(g.containers)]), [
    ['alpha', false, ['a1']],
    ['web', false, ['w1', 'w2']],
    ['Standalone', true, ['solo', 'solo2']],
  ]);
  assert.equal(groupContainersByStack([{ name: 'x' }], 'Loose')[0].stack, 'Loose');
  assert.deepEqual(groupContainersByStack(null), []);
  assert.deepEqual(groupContainersByStack([{ name: 'solo' }, { name: 'a', stack: 'a' }]).map((g) => g.stack), ['a', 'Standalone'], 'standalone sorts last even when it was seen first');
});

test('planBulkAction skips by permission, remote support, platform protection and current state', () => {
  const running = { name: 'run', state: 'running' };
  const stopped = { name: 'stop', state: 'exited' };
  const remote = { name: 'remote', state: 'running', capabilities: { actions: false } };
  const platform = { name: 'plat', state: 'running', is_platform: true };
  const all = [running, stopped, remote, platform, null];
  const reasons = (plan) => plan.skipped.map((s) => `${s.container.name}: ${s.reason}`);

  const start = planBulkAction(all, 'start', { canStart: true });
  assert.deepEqual(names(start.eligible), ['stop']);
  assert.deepEqual(reasons(start), ['run: Already running', 'remote: Remote actions unsupported', 'plat: Already running']);

  const stop = planBulkAction(all, 'stop', { canStop: true });
  assert.deepEqual(names(stop.eligible), ['run']);
  assert.deepEqual(reasons(stop), ['stop: Already stopped', 'remote: Remote actions unsupported', 'plat: Platform container protected']);

  const remove = planBulkAction(all, 'remove', { canDelete: true });
  assert.deepEqual(names(remove.eligible), ['run', 'stop']);
  assert.deepEqual(reasons(remove), ['remote: Remote actions unsupported', 'plat: Platform container protected']);

  const restart = planBulkAction([running, platform], 'restart', { canRestart: true });
  assert.deepEqual(names(restart.eligible), ['run', 'plat'], 'the platform may be restarted');
  assert.equal(restart.action, 'restart');
});

test('planBulkAction without permission or with an unknown action skips everything', () => {
  const plan = planBulkAction([{ name: 'a' }], 'start');
  assert.deepEqual(plan.eligible, []);
  assert.deepEqual(plan.skipped, [{ container: { name: 'a' }, reason: 'Missing permission' }]);
  assert.deepEqual(planBulkAction([{ name: 'a' }], 'explode', { canStart: true, canStop: true, canRestart: true, canDelete: true }).eligible, []);
  assert.deepEqual(planBulkAction(null, 'start', { canStart: true }), { action: 'start', eligible: [], skipped: [] });
});

const memoryStorage = (initial = {}) => {
  const data = { ...initial };
  return { getItem: (k) => (k in data ? data[k] : null), setItem: (k, v) => { data[k] = v; }, data };
};

test('loadTablePrefs returns fresh defaults when storage is missing, empty or unreadable', () => {
  assert.deepEqual(loadTablePrefs(null, 'k'), DEFAULT_TABLE_PREFS);
  assert.deepEqual(loadTablePrefs({}, 'k'), DEFAULT_TABLE_PREFS);
  assert.deepEqual(loadTablePrefs(memoryStorage(), 'k'), DEFAULT_TABLE_PREFS);
  assert.deepEqual(loadTablePrefs(memoryStorage({ k: '{broken' }), 'k'), DEFAULT_TABLE_PREFS);
  assert.deepEqual(loadTablePrefs(memoryStorage({ k: 'null' }), 'k'), DEFAULT_TABLE_PREFS);
  assert.deepEqual(loadTablePrefs(memoryStorage({ k: '7' }), 'k'), DEFAULT_TABLE_PREFS);
  assert.deepEqual(loadTablePrefs({ getItem() { throw new Error('denied'); } }, 'k'), DEFAULT_TABLE_PREFS);
  const a = loadTablePrefs(null, 'k');
  a.columns.ip = true;
  assert.equal(DEFAULT_TABLE_PREFS.columns.ip, false, 'defaults are copied, never shared');
});

test('loadTablePrefs validates stored values and merges columns over the defaults', () => {
  const storage = memoryStorage({
    k: JSON.stringify({ sortKey: 'image', sortDir: 'desc', groupByStack: 1, columns: { ip: true, created: false } }),
    bad: JSON.stringify({ sortKey: 5, sortDir: 'sideways', groupByStack: 0, columns: 'x' }),
  });
  assert.deepEqual(loadTablePrefs(storage, 'k'), {
    sortKey: 'image',
    sortDir: 'desc',
    groupByStack: true,
    columns: { health: false, ports: false, ip: true, created: false },
  });
  assert.deepEqual(loadTablePrefs(storage, 'bad'), DEFAULT_TABLE_PREFS);
});

test('saveTablePrefs writes JSON and silently ignores missing or failing storage', () => {
  const storage = memoryStorage();
  saveTablePrefs(storage, 'k', { sortKey: 'name' });
  assert.equal(storage.data.k, '{"sortKey":"name"}');
  assert.deepEqual(loadTablePrefs(storage, 'k').sortKey, 'name');
  assert.doesNotThrow(() => saveTablePrefs(null, 'k', {}));
  assert.doesNotThrow(() => saveTablePrefs({}, 'k', {}));
  assert.doesNotThrow(() => saveTablePrefs({ setItem() { throw new Error('quota'); } }, 'k', {}));
});
