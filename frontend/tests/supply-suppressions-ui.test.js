import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_VEX_BYTES,
  INTEL_STALE_HOURS,
  newSuppressionForm,
  suppressionTarget,
  suppressionScopeLabel,
  isSuppressionExpired,
  filterSuppressions,
  parseVexText,
  vexImportSummary,
  intelSummary,
} from '../src/features/supply/scanLogic.js';
import {
  validateImageSbomQuery,
  sbomFilename,
  packageTypesOf,
  filterImagePackages,
} from '../src/features/supply/sbomLogic.js';

test('newSuppressionForm accepts optional scope and fields', () => {
  assert.deepEqual(newSuppressionForm(), {
    vulnId: '',
    scope: 'image',
    image: '',
    reason: '',
    days: 30,
    owner: '',
  });
  assert.deepEqual(newSuppressionForm({ vulnId: 'CVE-2025-1', scope: 'global' }), {
    vulnId: 'CVE-2025-1',
    scope: 'global',
    image: '',
    reason: '',
    days: 30,
    owner: '',
  });
});

test('suppression scope labels and targets', () => {
  assert.equal(suppressionScopeLabel('global'), 'Global');
  assert.equal(suppressionScopeLabel('team'), 'Team');
  assert.equal(suppressionScopeLabel('image'), 'Image');
  assert.equal(suppressionScopeLabel('other'), 'Image');

  assert.equal(suppressionTarget({ scope: 'global' }), 'Every image');
  assert.equal(suppressionTarget({ scope: 'team', team_id: 4 }), 'Team #4');
  assert.equal(suppressionTarget({ scope: 'team' }), 'One team');
  assert.equal(suppressionTarget({ scope: 'image', image: 'nginx:1.27' }), 'nginx:1.27');
  assert.equal(suppressionTarget({ scope: 'image' }), 'One image');
});

test('isSuppressionExpired respects expired flag and expires_at timestamp', () => {
  const now = Date.parse('2026-12-10T12:00:00Z');
  assert.equal(isSuppressionExpired({ expired: true, expires_at: '2027-01-01T00:00:00Z' }, now), true);
  assert.equal(isSuppressionExpired({ expired: false, expires_at: '2026-12-10T12:00:00Z' }, now), true);
  assert.equal(isSuppressionExpired({ expired: false, expires_at: '2026-12-09T12:00:00Z' }, now), true);
  assert.equal(isSuppressionExpired({ expired: false, expires_at: '2026-12-11T12:00:00Z' }, now), false);
  assert.equal(isSuppressionExpired({}, now), false);
});

test('filterSuppressions filters by expiry, scope, and search text', () => {
  const now = Date.parse('2026-12-10T12:00:00Z');
  const rows = [
    { id: 1, vuln_id: 'CVE-2024-0001', scope: 'global', reason: 'Not used here', owner: 'alice', expires_at: '2027-01-01T00:00:00Z', expired: false },
    { id: 2, vuln_id: 'CVE-2024-0002', scope: 'image', image: 'nginx:1.27', reason: 'Mitigated by WAF', owner: 'bob', created_by: 'admin', expires_at: '2027-02-01T00:00:00Z', expired: false },
    { id: 3, vuln_id: 'CVE-2024-0003', scope: 'team', team_id: 2, reason: 'Old exception', owner: 'carol', expires_at: '2026-12-01T00:00:00Z', expired: true },
  ];

  assert.deepEqual(filterSuppressions(rows, {}, now).map((r) => r.id), [1, 2]);
  assert.deepEqual(filterSuppressions(rows, { includeExpired: true }, now).map((r) => r.id), [1, 2, 3]);
  assert.deepEqual(filterSuppressions(rows, { scope: 'image' }, now).map((r) => r.id), [2]);
  assert.deepEqual(filterSuppressions(rows, { scope: 'team', includeExpired: true }, now).map((r) => r.id), [3]);
  assert.deepEqual(filterSuppressions(rows, { query: 'waf' }, now).map((r) => r.id), [2]);
  assert.deepEqual(filterSuppressions(rows, { query: 'ALICE' }, now).map((r) => r.id), [1]);
  assert.deepEqual(filterSuppressions(rows, { query: 'admin' }, now).map((r) => r.id), [2]);
  assert.deepEqual(filterSuppressions(null, {}, now), []);
});

test('parseVexText validates size and JSON object structure', () => {
  assert.equal(parseVexText('{}', MAX_VEX_BYTES + 1).ok, false);
  assert.equal(parseVexText('not json').ok, false);
  assert.equal(parseVexText('[]').ok, false);
  assert.equal(parseVexText('null').ok, false);
  const ok = parseVexText('{"statements":[]}');
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.doc, { statements: [] });
});

test('vexImportSummary formats created and skipped counts', () => {
  assert.equal(vexImportSummary({ created: 0, skipped: [] }), 'The document had no statements to import.');
  assert.equal(vexImportSummary({ created: 1, skipped: [] }), 'Created 1 suppression.');
  assert.equal(vexImportSummary({ created: 3, skipped: [{ vuln: 'CVE-1', reason: 'dup' }] }), 'Created 3 suppressions; 1 skipped.');
});

test('intelSummary formats fresh, stale, and missing intel states', () => {
  const now = Date.parse('2026-12-10T12:00:00Z');
  const missing = intelSummary({ updated_at: '0001-01-01T00:00:00Z', last_error: 'timeout' }, now);
  assert.equal(missing.tone, 'warn');
  assert.equal(missing.error, 'timeout');
  assert.match(missing.text, /has not been downloaded yet/);

  const fresh = intelSummary({
    entries: 250000,
    kev_entries: 1200,
    updated_at: new Date(now - 2 * 3600000).toISOString(),
  }, now);
  assert.equal(fresh.tone, 'ok');
  assert.match(fresh.text, /250,000 CVEs tracked, 1,200 known exploited/);

  const stale = intelSummary({
    entries: 100,
    kev_entries: 10,
    updated_at: new Date(now - (INTEL_STALE_HOURS + 5) * 3600000).toISOString(),
  }, now);
  assert.equal(stale.tone, 'warn');
  assert.match(stale.text, /out of date/);
});

test('validateImageSbomQuery validates image references', () => {
  assert.equal(validateImageSbomQuery('').ok, false);
  assert.equal(validateImageSbomQuery('   ').ok, false);
  assert.equal(validateImageSbomQuery('nginx alpine').ok, false);
  assert.equal(validateImageSbomQuery('a'.repeat(513)).ok, false);
  assert.deepEqual(validateImageSbomQuery(' nginx:1.27 '), { ok: true, error: '', image: 'nginx:1.27' });
});

test('sbomFilename sanitizes image names for CycloneDX downloads', () => {
  assert.equal(sbomFilename('nginx:1.27'), 'lighthouse-sbom-nginx-1.27.cdx.json');
  assert.equal(sbomFilename('ghcr.io/org/app:v1.0'), 'lighthouse-sbom-ghcr.io-org-app-v1.0.cdx.json');
  assert.equal(sbomFilename('   '), 'lighthouse-sbom.cdx.json');
});

test('packageTypesOf and filterImagePackages filter image SBOM packages', () => {
  const pkgs = [
    { name: 'openssl', version: '3.0.11', type: 'apk', purl: 'pkg:apk/alpine/openssl@3.0.11' },
    { name: 'musl', version: '1.2.4', type: 'apk', purl: 'pkg:apk/alpine/musl@1.2.4' },
    { name: 'express', version: '4.19.2', type: 'npm', purl: 'pkg:npm/express@4.19.2' },
    { name: 'custom', version: '', type: '' },
  ];

  assert.deepEqual(packageTypesOf(pkgs), ['apk', 'npm']);
  assert.equal(filterImagePackages(pkgs).length, 4);
  assert.deepEqual(filterImagePackages(pkgs, { type: 'npm' }).map((p) => p.name), ['express']);
  assert.deepEqual(filterImagePackages(pkgs, { query: '3.0.11' }).map((p) => p.name), ['openssl']);
  assert.deepEqual(filterImagePackages(pkgs, { query: 'pkg:apk', type: 'apk' }).map((p) => p.name), ['openssl', 'musl']);
  assert.deepEqual(filterImagePackages(null), []);
});
