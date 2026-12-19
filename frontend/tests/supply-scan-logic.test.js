import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeSeverity, severityRank, severityColor, priorityBand, priorityStyle, formatEpss,
  flattenFindings, sortFindings, filterFindings, parseScanResult,
  diffSign, diffClass, diffLabel, diffCounts, summarizeDiff, diffIsEmpty, diffRows,
  formatDigest, pickDefaultPair, toggleComparePick, scanStatusLabel,
  validateSuppression, suppressionBody, daysUntil, expiryLabel, reportUrl, downloadName, safeHttpUrl,
  MAX_SUPPRESSION_DAYS,
} from '../src/features/supply/scanLogic.js';

test('advisory links must be http(s)', () => {
  assert.equal(safeHttpUrl('https://avd.aquasec.com/nvd/cve-2024-1'), 'https://avd.aquasec.com/nvd/cve-2024-1');
  assert.equal(safeHttpUrl('javascript:alert(1)'), '');
  assert.equal(safeHttpUrl('data:text/html,x'), '');
  assert.equal(safeHttpUrl(undefined), '');
  const [finding] = flattenFindings({ Results: [{ Target: 't', Vulnerabilities: [{ VulnerabilityID: 'CVE-1', PrimaryURL: 'javascript:alert(1)' }] }] });
  assert.equal(finding.url, '');
});

const report = {
  Results: [
    {
      Target: 'debian',
      Vulnerabilities: [
        { VulnerabilityID: 'CVE-2024-0001', PkgName: 'openssl', InstalledVersion: '1.0', FixedVersion: '1.1', Severity: 'CRITICAL', Title: 'openssl bug', fix_available: true, epss: 0.84123, epss_percentile: 0.99, kev: true, priority: 100 },
        { VulnerabilityID: 'CVE-2024-0002', PkgName: 'zlib', InstalledVersion: '2.0', Severity: 'LOW', fix_available: false, epss: null, kev: false, priority: 5 },
        { VulnerabilityID: 'GO-2026-5932', PkgName: 'x/crypto', InstalledVersion: 'v0.17', FixedVersion: 'v0.18', Severity: 'HIGH', fix_available: true, priority: 40, suppressed: true, suppression: { reason: 'false positive' } },
      ],
    },
    { Target: 'empty' },
  ],
};

test('severities are normalised and ranked', () => {
  assert.equal(normalizeSeverity(' critical '), 'CRITICAL');
  assert.equal(normalizeSeverity('weird'), 'UNKNOWN');
  assert.equal(normalizeSeverity(undefined), 'UNKNOWN');
  assert.ok(severityRank('CRITICAL') > severityRank('high'));
  assert.ok(severityRank('LOW') > severityRank('nonsense'));
  assert.equal(severityColor('critical'), 'var(--error)');
  assert.equal(severityColor('???'), severityColor('UNKNOWN'));
});

test('priority bands follow the backend thresholds', () => {
  const cases = [[0, 'low'], [24, 'low'], [25, 'medium'], [49, 'medium'], [50, 'high'], [69, 'high'], [70, 'urgent'], [100, 'urgent'], ['55', 'high'], [NaN, 'low'], [undefined, 'low'], [null, 'low']];
  for (const [p, band] of cases) assert.equal(priorityBand(p), band, `priority ${p}`);
});

test('priority colours and classes per band', () => {
  assert.deepEqual(priorityStyle(95), { band: 'urgent', label: 'Urgent', cssClass: 'prio-urgent', color: 'var(--error)' });
  assert.equal(priorityStyle(55).cssClass, 'prio-high');
  assert.equal(priorityStyle(55).color, 'var(--warning)');
  assert.equal(priorityStyle(30).cssClass, 'prio-medium');
  assert.equal(priorityStyle(3).cssClass, 'prio-low');
  assert.equal(priorityStyle('urgent').band, 'urgent', 'a band name is accepted');
  assert.equal(priorityStyle('bogus').band, 'low', 'an unknown band is treated as no priority');
  const colors = new Set(['urgent', 'high', 'medium', 'low'].map((b) => priorityStyle(b).color));
  assert.equal(colors.size, 4, 'every band has its own colour');
});

test('EPSS is a percentage, and missing data is never shown as 0%', () => {
  assert.equal(formatEpss(0.84123), '84%');
  assert.equal(formatEpss(0.048), '4.8%');
  assert.equal(formatEpss(0.005), '0.5%');
  assert.equal(formatEpss(0.0004), '<0.1%');
  assert.equal(formatEpss(0), '0.0%');
  assert.equal(formatEpss(1), '100%');
  for (const bad of [null, undefined, '', 'abc', -0.1, 1.5, NaN]) assert.equal(formatEpss(bad), 'n/a', String(bad));
});

test('flattenFindings carries the enrichment and tolerates plain reports', () => {
  const list = flattenFindings(report);
  assert.equal(list.length, 3);
  assert.deepEqual(list.map((f) => f.id), ['CVE-2024-0001', 'CVE-2024-0002', 'GO-2026-5932']);
  assert.equal(list[0].kev, true);
  assert.equal(list[0].priority, 100);
  assert.equal(list[1].epss, null);
  assert.equal(list[2].suppressed, true);
  assert.equal(list[2].suppression.reason, 'false positive');

  const plain = flattenFindings({ Results: [{ Target: 't', Vulnerabilities: [{ VulnerabilityID: 'X', Severity: 'high', FixedVersion: '2' }, { VulnerabilityID: 'Y' }] }] });
  assert.equal(plain[0].priority, null);
  assert.equal(plain[0].fix, true, 'fix availability falls back to the fixed version');
  assert.equal(plain[1].fix, false);
  assert.equal(plain[1].severity, 'UNKNOWN');
  assert.deepEqual(flattenFindings(null), []);
  assert.deepEqual(flattenFindings({}), []);
});

test('sortFindings: priority, then severity, then id; unscored last', () => {
  const sorted = sortFindings([
    { id: 'B', severity: 'LOW', priority: null },
    { id: 'A', severity: 'LOW', priority: 5 },
    { id: 'C', severity: 'CRITICAL', priority: 50 },
    { id: 'D', severity: 'HIGH', priority: 50 },
    { id: 'E', severity: 'CRITICAL', priority: null },
    { id: 'A2', severity: 'CRITICAL', priority: 50 },
  ]);
  assert.deepEqual(sorted.map((f) => f.id), ['A2', 'C', 'D', 'A', 'E', 'B']);
  const input = [{ id: 'x', severity: 'LOW', priority: 1 }, { id: 'y', severity: 'LOW', priority: 2 }];
  sortFindings(input);
  assert.equal(input[0].id, 'x', 'the input is not mutated');
});

test('filterFindings applies the toggles and the search', () => {
  const list = flattenFindings(report);
  assert.deepEqual(filterFindings(list).map((f) => f.id), ['CVE-2024-0001', 'CVE-2024-0002']);
  assert.deepEqual(filterFindings(list, { showSuppressed: true }).length, 3);
  assert.deepEqual(filterFindings(list, { fixableOnly: true }).map((f) => f.id), ['CVE-2024-0001']);
  assert.deepEqual(filterFindings(list, { fixableOnly: true, showSuppressed: true }).map((f) => f.id), ['CVE-2024-0001', 'GO-2026-5932']);
  assert.deepEqual(filterFindings(list, { query: ' ZLIB ' }).map((f) => f.id), ['CVE-2024-0002']);
  assert.deepEqual(filterFindings(list, { query: 'openssl bug' }).map((f) => f.id), ['CVE-2024-0001'], 'the title is searched too');
  assert.deepEqual(filterFindings(list, { query: 'nothing matches this' }), []);
});

test('parseScanResult counts what is shown, not what is suppressed', () => {
  const parsed = parseScanResult({ created_at: '2026-12-07T10:00:00Z', image_digest: 'sha256:abc', suppressed_count: 2, result: JSON.stringify(report) });
  assert.deepEqual(parsed.counts, { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 1, UNKNOWN: 0 });
  assert.equal(parsed.total, 2);
  assert.equal(parsed.fixable, 1);
  assert.equal(parsed.kev, 1);
  assert.equal(parsed.suppressedCount, 2);
  assert.equal(parsed.error, '');
  assert.equal(parsed.createdAt, '2026-12-07T10:00:00Z');
  assert.equal(parsed.imageDigest, 'sha256:abc');
});

test('parseScanResult: failed scans and odd input', () => {
  const failed = parseScanResult({ result: '{"Error":"trivy scan failed: boom"}' });
  assert.equal(failed.error, 'trivy scan failed: boom');
  assert.equal(failed.total, 0, 'a failed scan is not "0 vulnerabilities"');

  assert.match(parseScanResult({ result: 'not json' }).error, /unreadable/);
  assert.equal(parseScanResult({ result: '{}' }).total, 0);
  assert.equal(parseScanResult({ result: '{}' }).error, '');
  assert.equal(parseScanResult({ result: 'null' }).error, '');
  assert.equal(parseScanResult({}).total, 0);
  assert.equal(parseScanResult(undefined).suppressedCount, 0);
});

test('diff signs, classes and labels', () => {
  assert.equal(diffSign('new'), '+');
  assert.equal(diffSign('fixed'), '\u2212');
  assert.equal(diffSign('unchanged'), '=');
  assert.equal(diffSign('other'), '');
  assert.equal(diffClass('new'), 'diff-new');
  assert.equal(diffClass('fixed'), 'diff-fixed');
  assert.equal(diffClass('unchanged'), 'diff-same');
  assert.equal(diffLabel('new'), 'New');
  assert.equal(diffLabel('fixed'), 'Fixed');
  assert.equal(diffLabel('weird'), 'weird');
});

const diff = {
  counts: { new: 2, fixed: 1, unchanged: 3 },
  new: [
    { vulnerability_id: 'CVE-2024-0004', package: 'busybox', installed_version: '1.0', fixed_version: '1.2', severity: 'HIGH', priority: 40, kev: false, fix_available: true, epss: 0.1 },
    { vulnerability_id: 'CVE-2024-0005', package: 'tar', installed_version: '2', severity: 'weird', title: 'tar', primary_url: 'https://x' },
  ],
  fixed: [{ vulnerability_id: 'CVE-2024-0001', package: 'openssl', installed_version: '1.0', fixed_version: '1.1', severity: 'CRITICAL', priority: 100, kev: true }],
  unchanged: [{ vulnerability_id: 'CVE-2024-0002', package: 'zlib', installed_version: '2.0', severity: 'LOW' }],
};

test('summarizeDiff and counts', () => {
  assert.equal(summarizeDiff(diff), '2 new, 1 fixed, 3 unchanged');
  assert.deepEqual(diffCounts(diff), { new: 2, fixed: 1, unchanged: 3 });
  assert.deepEqual(diffCounts({ new: [1, 2], fixed: [], unchanged: [1] }), { new: 2, fixed: 0, unchanged: 1 }, 'falls back to the lists');
  assert.deepEqual(diffCounts(null), { new: 0, fixed: 0, unchanged: 0 });
  assert.equal(diffIsEmpty(diff), false);
  assert.equal(diffIsEmpty({ counts: { new: 0, fixed: 0, unchanged: 9 } }), true, 'unchanged findings are not a change');
});

test('diffRows renders +new and \u2212fixed (unchanged on request)', () => {
  const rows = diffRows(diff);
  assert.deepEqual(rows.map((r) => `${r.sign}${r.id}`), ['+CVE-2024-0004', '+CVE-2024-0005', '\u2212CVE-2024-0001']);
  assert.deepEqual(rows.map((r) => r.cls), ['diff-new', 'diff-new', 'diff-fixed']);
  assert.equal(rows[0].fix, true);
  assert.equal(rows[0].priority, 40);
  assert.equal(rows[1].severity, 'UNKNOWN');
  assert.equal(rows[1].priority, null);
  assert.equal(rows[1].url, 'https://x');
  assert.equal(rows[2].kev, true);
  assert.equal(new Set(rows.map((r) => r.key)).size, rows.length, 'keys are unique');

  const all = diffRows(diff, { showUnchanged: true });
  assert.equal(all.length, 4);
  assert.deepEqual(all.at(-1), { ...all.at(-1), sign: '=', cls: 'diff-same', id: 'CVE-2024-0002' });
  assert.deepEqual(diffRows(null), []);
  assert.deepEqual(diffRows({}), []);
});

test('digests are shortened for display', () => {
  assert.equal(formatDigest(`sha256:${'a1b2c3d4e5f6'.padEnd(64, '0')}`), 'sha256:a1b2c3d4e5f6\u2026');
  assert.equal(formatDigest('nginx'), 'nginx');
  assert.equal(formatDigest(undefined), '');
});

test('the history compares the two newest successful scans by default', () => {
  const scans = [{ id: 9, status: 'ok' }, { id: 8, status: 'error' }, { id: 7, status: 'ok' }, { id: 3, status: 'ok' }];
  assert.deepEqual(pickDefaultPair(scans), { from: 7, to: 9 });
  assert.equal(pickDefaultPair([{ id: 1, status: 'ok' }, { id: 2, status: 'error' }]), null);
  assert.equal(pickDefaultPair([]), null);
  assert.equal(pickDefaultPair(undefined), null);
});

test('picking scans to compare keeps two, oldest first', () => {
  assert.deepEqual(toggleComparePick([], 5), [5]);
  assert.deepEqual(toggleComparePick([5], 3), [3, 5]);
  assert.deepEqual(toggleComparePick([3, 5], 9), [5, 9], 'a third pick replaces the oldest pick');
  assert.deepEqual(toggleComparePick([3, 5], 3), [5], 'picking again unpicks');
});

test('scan status labels', () => {
  assert.equal(scanStatusLabel({ status: 'error' }), 'Failed');
  assert.equal(scanStatusLabel({ status: 'ok', counts: { total: 12 } }), '12 findings');
  assert.equal(scanStatusLabel({ status: 'ok' }), '0 findings');
});

const goodForm = { vulnId: 'cve-2024-1234', reason: 'Not reachable from the network', days: 30, scope: 'image', image: 'nginx:1.27', owner: '' };

test('suppression form validation mirrors the server', () => {
  assert.deepEqual(validateSuppression(goodForm), { ok: true, errors: {} });
  const bad = (override, opts) => validateSuppression({ ...goodForm, ...override }, opts).errors;

  assert.ok(bad({ vulnId: '' }).vulnId);
  assert.ok(bad({ vulnId: 'a b' }).vulnId);
  assert.ok(bad({ vulnId: "CVE-1'; DROP" }).vulnId);
  assert.ok(bad({ reason: '' }).reason, 'a reason is required');
  assert.ok(bad({ reason: '   \n  ' }).reason);
  assert.ok(bad({ reason: 'x'.repeat(501) }).reason);
  assert.equal(validateSuppression({ ...goodForm, reason: 'x'.repeat(500) }).ok, true);
  for (const days of [0, -1, 366, 1.5, NaN, '', 'soon']) assert.ok(bad({ days }).days, `days ${days}`);
  for (const days of [1, 365, '30']) assert.equal(bad({ days }).days, undefined, `days ${days}`);
  assert.equal(MAX_SUPPRESSION_DAYS, 365);
  assert.ok(bad({ scope: 'image', image: '' }).scope);
  assert.ok(bad({ scope: 'everyone' }).scope);
  assert.ok(bad({ scope: 'global' }, { isAdmin: false }).scope, 'only administrators suppress everywhere');
  assert.equal(validateSuppression({ ...goodForm, scope: 'global', image: '' }, { isAdmin: true }).ok, true);
  assert.ok(bad({ owner: 'o'.repeat(101) }).owner);
});

test('the suppression request body is normalised', () => {
  assert.deepEqual(suppressionBody(goodForm), {
    vuln_id: 'CVE-2024-1234', scope: 'image', reason: 'Not reachable from the network', expires_in_days: 30, image: 'nginx:1.27',
  });
  assert.deepEqual(
    suppressionBody({ ...goodForm, scope: 'global', image: 'ignored', reason: '  two\n lines ', days: '90', owner: ' Alice ' }),
    { vuln_id: 'CVE-2024-1234', scope: 'global', reason: 'two lines', expires_in_days: 90, owner: 'Alice' },
  );
  assert.equal('image' in suppressionBody({ ...goodForm, scope: 'global' }), false, 'a global suppression names no image');
});

test('expiry labels', () => {
  const now = Date.parse('2026-12-07T12:00:00Z');
  const at = (ms) => new Date(now + ms).toISOString();
  const day = 86400000;
  assert.equal(expiryLabel(at(10 * day), now), 'expires in 10 days');
  assert.equal(expiryLabel(at(2 * day - 1000), now), 'expires tomorrow');
  assert.equal(expiryLabel(at(3600000), now), 'expires today');
  assert.equal(expiryLabel(at(-3600000), now), 'expired yesterday');
  assert.equal(expiryLabel(at(-3 * day), now), 'expired 3 days ago');
  assert.equal(expiryLabel('garbage', now), '');
  assert.equal(daysUntil('garbage', now), null);
  assert.equal(daysUntil(at(day), now), 1);
});

test('report URLs and download names', () => {
  assert.equal(reportUrl(), '/api/scans/report?format=csv');
  assert.equal(reportUrl({ format: 'json', fixableOnly: true, includeSuppressed: true }), '/api/scans/report?format=json&fixable=1&include_suppressed=1');
  assert.equal(reportUrl({ format: 'xml' }), '/api/scans/report?format=csv', 'only known formats are requested');
  assert.equal(reportUrl({ image: 'my reg/app:1&x=1' }), '/api/scans/report?format=csv&image=my+reg%2Fapp%3A1%26x%3D1', 'the image is encoded');
  assert.equal(downloadName('lighthouse-vulnerabilities', 'csv', new Date('2026-12-07T23:59:59Z')), 'lighthouse-vulnerabilities-2026-12-07.csv');
});
