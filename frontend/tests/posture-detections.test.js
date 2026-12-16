import test from 'node:test';
import assert from 'node:assert/strict';
import {
  sortDetections,
  filterDetections,
  humanizeKey,
  paramLabel,
  evidenceRows,
  attributionLabel,
  mitreLink,
  detectionCounts,
  parseAllowlist,
  validateAllowlist,
  SINCE_OPTIONS,
} from '../src/features/posture/postureHelpers.js';
import feature from '../src/features/posture/index.js';

const detection = (over) => ({
  id: 1,
  time: '2026-06-15T12:00:00Z',
  rule_id: 'DR-004',
  title: 'Out-of-band docker exec',
  mitre: 'T1609',
  severity: 'high',
  subject: 'web',
  summary: 'A command (sh) was run inside web without going through LightHouse.',
  attributed: false,
  status: 'new',
  ...over,
});

test('detections are listed newest first without mutating the input', () => {
  const input = [detection({ id: 1, time: '2026-06-15T10:00:00Z' }), detection({ id: 3, time: '2026-06-15T12:00:00Z' }), detection({ id: 2, time: '2026-06-15T12:00:00Z' })];
  const copy = JSON.parse(JSON.stringify(input));
  assert.deepEqual(sortDetections(input).map((d) => d.id), [3, 2, 1]);
  assert.deepEqual(input, copy);
  assert.deepEqual(sortDetections(undefined), []);
});

test('detections filter by text and by out-of-band only', () => {
  const list = [
    detection({ id: 1 }),
    detection({ id: 2, rule_id: 'DR-001', title: 'Privileged container created', mitre: 'T1611', subject: 'runner', attributed: true, summary: 'The container runs in privileged mode.' }),
  ];
  assert.deepEqual(filterDetections(list, {}).map((d) => d.id), [1, 2]);
  assert.deepEqual(filterDetections(list, { outOfBandOnly: true }).map((d) => d.id), [1]);
  assert.deepEqual(filterDetections(list, { search: 'T1611' }).map((d) => d.id), [2]);
  assert.deepEqual(filterDetections(list, { search: ' privileged ' }).map((d) => d.id), [2]);
  assert.deepEqual(filterDetections(list, { search: 'runner', outOfBandOnly: true }), []);
  assert.deepEqual(filterDetections(null), []);
});

test('evidence is shown as sorted, humanised, bounded rows', () => {
  assert.equal(humanizeKey('new_ports'), 'New ports');
  assert.equal(humanizeKey('lighthouse-user'), 'Lighthouse user');
  assert.equal(humanizeKey(''), '');
  assert.equal(paramLabel('memory_mb'), 'Memory limit (MB)');
  assert.equal(paramLabel('policy'), 'Restart policy');
  assert.equal(paramLabel('some_new_param'), 'Some new param', 'unknown parameters are humanised');
  const rows = evidenceRows({ program: 'sh', arguments: 2, image: 'nginx:1.27', note: 'x'.repeat(400), gone: null });
  assert.deepEqual(rows.map((r) => r.key), ['arguments', 'gone', 'image', 'note', 'program']);
  assert.equal(rows.find((r) => r.key === 'arguments').value, '2');
  assert.equal(rows.find((r) => r.key === 'gone').value, '');
  assert.equal(rows.find((r) => r.key === 'note').value.length, 301);
  assert.deepEqual(evidenceRows(undefined), []);
});

test('attribution says whether LightHouse did it', () => {
  assert.equal(attributionLabel(detection({ attributed: false })), 'Not done through LightHouse');
  assert.equal(attributionLabel(detection({ attributed: true })), 'Done through LightHouse');
  assert.equal(attributionLabel(detection({ attributed: true, evidence: { lighthouse_user: 'alice' } })), 'Done through LightHouse by alice');
  assert.equal(attributionLabel(null), '');
});

test('MITRE links only point at attack.mitre.org', () => {
  assert.equal(mitreLink({ mitre_url: 'https://attack.mitre.org/techniques/T1609/' }), 'https://attack.mitre.org/techniques/T1609/');
  assert.equal(mitreLink({ mitre_url: 'https://evil.example/techniques/T1609/' }), '');
  assert.equal(mitreLink({ mitre_url: 'javascript:alert(1)' }), '');
  assert.equal(mitreLink({}), '');
  assert.equal(mitreLink(null), '');
});

test('detection counts for the page header', () => {
  const counts = detectionCounts([
    detection({ id: 1, severity: 'critical' }),
    detection({ id: 2, severity: 'high', attributed: true }),
    detection({ id: 3, severity: 'medium', status: 'acked' }),
  ]);
  assert.deepEqual(counts, { total: 3, new: 2, outOfBand: 2, critical: 1, high: 1 });
  assert.deepEqual(detectionCounts(undefined), { total: 0, new: 0, outOfBand: 0, critical: 0, high: 0 });
});

test('the registry allow-list is parsed, de-duplicated and validated like the server does', () => {
  assert.deepEqual(parseAllowlist('Docker.io, ghcr.io\n  registry.example.com:5000 ghcr.io'), ['docker.io', 'ghcr.io', 'registry.example.com:5000']);
  assert.deepEqual(parseAllowlist(''), []);
  assert.deepEqual(parseAllowlist(undefined), []);
  assert.equal(validateAllowlist(['docker.io', '*.example.com', 'registry.local:5000']), '');
  assert.equal(validateAllowlist([]), '', 'an empty list is allowed: it switches the rule off');
  for (const bad of ['https://docker.io', 'docker.io/library', 'a b', '-bad.com', 'host:99999x', '*', '*.', 'x'.repeat(254)]) {
    assert.match(validateAllowlist([bad]), /not a valid registry host/, `rejects ${bad.slice(0, 20)}`);
  }
  assert.match(validateAllowlist(Array.from({ length: 51 }, (_, i) => `r${i}.example.com`)), /At most 50/);
});

test('the since options are the ones the API understands', () => {
  for (const opt of SINCE_OPTIONS) {
    assert.match(opt.value, /^[0-9]{1,4}[mhd]$/);
  }
});

test('the posture feature registers its pages, nav items and container card', () => {
  const paths = feature.routes.map((r) => r.path);
  assert.deepEqual(paths, ['/posture', '/detections']);
  assert.ok(feature.routes.every((r) => typeof r.component === 'function'), 'pages load lazily');
  assert.ok(feature.routes.every((r) => !r.meta?.requiresAdmin), 'every user can open them; the API filters what they see');

  assert.deepEqual(feature.nav.map((n) => n.to), ['/posture', '/detections']);
  assert.equal(feature.nav[0].visible({ is_admin: false }), true);
  assert.equal(feature.nav[0].visible(null), false, 'nothing is shown before the user is known');
  assert.ok(feature.nav.every((n) => Array.isArray(n.elements) && n.elements.length > 0));

  assert.equal(feature.slots.length, 1);
  assert.equal(feature.slots[0].slot, 'container-detail');
  assert.equal(feature.slots[0].visible({ username: 'bob' }), true);
  assert.equal(feature.slots[0].visible(null), false);
});
