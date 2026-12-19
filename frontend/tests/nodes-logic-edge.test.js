import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SPOKE_IMAGE,
  buildSpokeSnippets,
  collectNodeLabels,
  filterNodes,
  formatLabelsText,
  formatLastSeen,
  isInsecureHubUrl,
  labelEntries,
  nodeAuthBadge,
  nodeMatchesLabel,
  parseLabelsInput,
  spokePolicySummary,
  summarizeNodes,
  validateDisplayName,
  validateNodeName,
  validateNote,
} from '../src/features/fleet/nodesLogic.js';

test('validators treat non-strings as empty and report each rule', () => {
  assert.equal(validateNodeName(undefined), 'Node name is required.');
  assert.equal(validateNodeName('  '), 'Node name is required.');
  assert.match(validateNodeName('-bad'), /^Node name must be 1-63 characters/);
  assert.match(validateNodeName('LOCAL'), /reserved for the hub/);
  assert.match(validateNodeName('Hub-1', ' hub-1 '), /reserved for the hub/);
  assert.equal(validateNodeName('spoke-1', 'hub-1'), '');
  assert.equal(validateNodeName('hub-1'), '', 'without a hub id only "local" is reserved');
  assert.equal(validateNote(42), '');
  assert.equal(validateNote('x'.repeat(200)), '');
  assert.equal(validateNote('x'.repeat(201)), 'Note must be at most 200 characters.');
  assert.equal(validateDisplayName(null), '');
  assert.equal(validateDisplayName('Rack A'), '');
  assert.equal(validateDisplayName('x'.repeat(65)), 'Display name must be at most 64 characters.');
  assert.equal(validateDisplayName('bad\u0007name'), 'Display name must contain only printable characters.');
  assert.equal(validateDisplayName('bad\u007fname'), 'Display name must contain only printable characters.');
});

test('parseLabelsInput accepts newline and comma lists, flags bad keys and values, and caps the count', () => {
  assert.deepEqual(parseLabelsInput(undefined), { labels: {}, error: '' });
  assert.deepEqual(parseLabelsInput('   '), { labels: {}, error: '' });
  assert.deepEqual(parseLabelsInput('env=prod, tier\nregion = eu-1,,'), { labels: { env: 'prod', tier: '', region: 'eu-1' }, error: '' });
  assert.match(parseLabelsInput('=x').error, /^Label key "" must be/);
  assert.match(parseLabelsInput('ok=1, bad key=2').error, /^Label key "bad key"/);
  assert.match(parseLabelsInput('k=bad value').error, /^Label "k" value must be at most 63/);
  assert.equal(parseLabelsInput('k=bad value').labels, null);
  const many = Array.from({ length: 21 }, (_, i) => `k${i}=v`).join(',');
  assert.deepEqual(parseLabelsInput(many), { labels: null, error: 'At most 20 labels are allowed.' });
  assert.equal(Object.keys(parseLabelsInput(many.split(',').slice(0, 20).join(',')).labels).length, 20);
});

test('labelEntries and formatLabelsText sort keys and print empty values as bare keys', () => {
  assert.deepEqual(labelEntries(null), []);
  assert.deepEqual(labelEntries([]), []);
  assert.deepEqual(labelEntries('x'), []);
  assert.deepEqual(labelEntries({ b: 2, a: null, c: undefined }), [{ key: 'a', value: '' }, { key: 'b', value: '2' }, { key: 'c', value: '' }]);
  assert.equal(formatLabelsText({ env: 'prod', zone: '', a: 1 }), 'a=1, env=prod, zone');
  assert.equal(formatLabelsText(undefined), '');
});

test('collectNodeLabels merges unique labels across nodes, tolerating junk', () => {
  assert.deepEqual(collectNodeLabels(null), []);
  assert.deepEqual(collectNodeLabels([null, {}, { labels: { env: 'prod', edge: '' } }, { labels: { env: 'prod' } }, { labels: { env: 'dev' } }]), ['edge', 'env=dev', 'env=prod']);
});

test('nodeMatchesLabel: exact key=value, bare key, substring and missing labels', () => {
  const node = { labels: { env: 'prod', region: 'eu-west' } };
  assert.equal(nodeMatchesLabel(node, undefined), true);
  assert.equal(nodeMatchesLabel(node, '  '), true);
  assert.equal(nodeMatchesLabel({}, 'env'), false);
  assert.equal(nodeMatchesLabel({ labels: 'x' }, 'env'), false);
  assert.equal(nodeMatchesLabel(null, 'env'), false);
  assert.equal(nodeMatchesLabel(node, 'env=prod'), true);
  assert.equal(nodeMatchesLabel(node, ' env = prod '), true);
  assert.equal(nodeMatchesLabel(node, 'env=dev'), false);
  assert.equal(nodeMatchesLabel(node, 'zone=prod'), false);
  assert.equal(nodeMatchesLabel(node, 'region'), true);
  assert.equal(nodeMatchesLabel(node, 'WEST'), true, 'case-insensitive substring over key=value');
  assert.equal(nodeMatchesLabel(node, 'nothing'), false);
});

test('filterNodes applies status, label and free-text filters and drops empty entries', () => {
  const nodes = [
    { id: 'a1', connected: true, display_name: 'Alpha', last_ip: '10.0.0.1', version: '1.2.0', labels: { env: 'prod' } },
    { id: 'b2', connected: false, maintenance: true, labels: { env: 'dev' } },
    { id: 'c3', connected: true, maintenance: true },
    null,
  ];
  const ids = (list) => list.map((n) => n.id);
  assert.deepEqual(ids(filterNodes(nodes)), ['a1', 'b2', 'c3']);
  assert.deepEqual(ids(filterNodes(nodes, { status: 'online' })), ['a1', 'c3']);
  assert.deepEqual(ids(filterNodes(nodes, { status: 'offline' })), ['b2']);
  assert.deepEqual(ids(filterNodes(nodes, { status: 'maintenance' })), ['b2', 'c3']);
  assert.deepEqual(ids(filterNodes(nodes, { label: 'env=dev' })), ['b2']);
  assert.deepEqual(ids(filterNodes(nodes, { search: ' ALPHA ' })), ['a1']);
  assert.deepEqual(ids(filterNodes(nodes, { search: '10.0.0' })), ['a1']);
  assert.deepEqual(ids(filterNodes(nodes, { search: '1.2.0' })), ['a1']);
  assert.deepEqual(ids(filterNodes(nodes, { search: 'env=prod' })), ['a1']);
  assert.deepEqual(ids(filterNodes(nodes, { search: 'zzz' })), []);
  assert.deepEqual(ids(filterNodes(nodes, { search: 5 })), ['a1', 'b2', 'c3']);
  assert.deepEqual(filterNodes(undefined), []);
});

test('summarizeNodes counts connectivity, maintenance and workloads', () => {
  assert.deepEqual(summarizeNodes(undefined), { total: 0, connected: 0, offline: 0, maintenance: 0, workloads: 0 });
  assert.deepEqual(
    summarizeNodes([{ connected: true, container_count: 3 }, { maintenance: true, container_count: '2' }, null, { container_count: 'x' }]),
    { total: 4, connected: 1, offline: 2, maintenance: 1, workloads: 5 },
  );
});

test('formatLastSeen: hub is "Now", missing or epoch times are "Never", real times are localised', () => {
  assert.equal(formatLastSeen(null), 'Never');
  assert.equal(formatLastSeen({ role: 'hub' }), 'Now');
  assert.equal(formatLastSeen({}), 'Never');
  assert.equal(formatLastSeen({ last_seen: 'garbage' }), 'Never');
  assert.equal(formatLastSeen({ last_seen: '1970-01-01T00:00:00Z' }), 'Never');
  assert.equal(formatLastSeen({ last_seen: '2026-06-03T12:00:00Z' }), new Date('2026-06-03T12:00:00Z').toLocaleString());
});

test('nodeAuthBadge distinguishes shared tokens, per-node tokens and nothing', () => {
  assert.equal(nodeAuthBadge(null), null);
  assert.equal(nodeAuthBadge({ role: 'hub', auth_method: 'shared' }), null);
  assert.equal(nodeAuthBadge({ auth_method: 'shared' }).tone, 'warning');
  assert.equal(nodeAuthBadge({ auth_method: 'node_token' }).label, 'Per-node token');
  assert.equal(nodeAuthBadge({ token_enrolled: true }).tone, 'success');
  assert.equal(nodeAuthBadge({ auth_method: 'other' }), null);
});

test('spokePolicySummary lists known actions first in a fixed order, then the rest alphabetically', () => {
  assert.deepEqual(spokePolicySummary(null), []);
  assert.deepEqual(spokePolicySummary('x'), []);
  assert.deepEqual(
    spokePolicySummary({ zeta: 1, shell: 0, exec: true, start: true, remove: false, alpha: 0 }),
    [
      { action: 'start', allowed: true },
      { action: 'remove', allowed: false },
      { action: 'shell', allowed: false },
      { action: 'alpha', allowed: false },
      { action: 'exec', allowed: true },
      { action: 'zeta', allowed: true },
    ],
  );
  assert.deepEqual(spokePolicySummary({ stop: 1, restart: 1, start: 1 }).map((p) => p.action), ['start', 'stop', 'restart']);
});

test('isInsecureHubUrl flags plain http and ws only', () => {
  assert.equal(isInsecureHubUrl(' HTTP://hub '), true);
  assert.equal(isInsecureHubUrl('ws://hub'), true);
  assert.equal(isInsecureHubUrl('https://hub'), false);
  assert.equal(isInsecureHubUrl('wss://hub'), false);
  assert.equal(isInsecureHubUrl(undefined), false);
});

test('buildSpokeSnippets fills in defaults and quotes values for shell and YAML', () => {
  const defaults = buildSpokeSnippets({});
  assert.equal(defaults.insecureWs, false);
  assert.match(defaults.dockerRun, /--name 'lighthouse-spoke-spoke-1'/);
  assert.match(defaults.dockerRun, /-e HUB_URL='https:\/\/lighthouse-hub\.example\.com'/);
  assert.match(defaults.dockerRun, /-e HUB_TOKEN='' \\/);
  assert.ok(defaults.dockerRun.endsWith(`  ${DEFAULT_SPOKE_IMAGE}`));
  assert.match(defaults.compose, new RegExp(`image: ${DEFAULT_SPOKE_IMAGE.replace(/[.]/g, '\\.')}`));
  assert.doesNotMatch(defaults.compose, /HUB_ALLOW_INSECURE_WS/);

  const custom = buildSpokeSnippets({ nodeName: " it's ", token: ' tok en: ', hubUrl: 'http://hub:8000///', image: ' img:1 ' });
  assert.equal(custom.insecureWs, true);
  assert.match(custom.dockerRun, /-e NODE_ID='it'\\''s'/, 'single quotes are escaped for the shell');
  assert.match(custom.dockerRun, /-e HUB_URL='http:\/\/hub:8000'/, 'trailing slashes are removed');
  assert.match(custom.dockerRun, /HUB_ALLOW_INSECURE_WS=true/);
  assert.ok(custom.dockerRun.endsWith('  img:1'));
  assert.match(custom.compose, /HUB_TOKEN: "tok en:"/, 'YAML-unsafe values are double-quoted');
  assert.match(custom.compose, /NODE_ID: "it's"/);
  assert.match(custom.compose, /HUB_URL: http:\/\/hub:8000$/m);
  assert.match(custom.compose, /HUB_ALLOW_INSECURE_WS: "true"/);
  assert.match(buildSpokeSnippets({ nodeName: 'n', token: 'a:' }).compose, /HUB_TOKEN: "a:"/, 'a trailing colon is quoted');
});
