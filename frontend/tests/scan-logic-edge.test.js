import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DIFF_KINDS,
  MAX_VEX_BYTES,
  classifyTargetLayer,
  countByLayer,
  daysUntil,
  diffClass,
  diffCounts,
  diffIsEmpty,
  diffLabel,
  diffRows,
  diffSign,
  downloadName,
  expiryLabel,
  filterFindings,
  filterSuppressions,
  flattenFindings,
  formatDigest,
  formatEpss,
  intelSummary,
  isSuppressionExpired,
  newSuppressionForm,
  normalizeSeverity,
  parseScanResult,
  parseVexText,
  pickDefaultPair,
  priorityBand,
  priorityStyle,
  reportUrl,
  safeHttpUrl,
  scanStatusLabel,
  severityColor,
  severityRank,
  sortFindings,
  summarizeDiff,
  suppressionBody,
  suppressionScopeLabel,
  suppressionTarget,
  toggleComparePick,
  validateSuppression,
  vexImportSummary,
} from '../src/features/supply/scanLogic.js';

const DAY = 86400000;
const NOW = Date.parse('2026-06-03T12:00:00Z');

test('severity and priority helpers map unknown input to the lowest level', () => {
  assert.equal(normalizeSeverity(' high '), 'HIGH');
  assert.equal(normalizeSeverity('bogus'), 'UNKNOWN');
  assert.equal(normalizeSeverity(null), 'UNKNOWN');
  assert.equal(severityRank('critical'), 5);
  assert.equal(severityRank(undefined), 1);
  assert.equal(severityColor('critical'), 'var(--error)');
  assert.equal(severityColor('nope'), 'var(--text-mute)');
  assert.deepEqual(['x', 0, 24.9, 25, 49, 50, 69, 70, 100].map(priorityBand), ['low', 'low', 'low', 'medium', 'medium', 'high', 'high', 'urgent', 'urgent']);
  assert.equal(priorityStyle('high').label, 'High');
  assert.equal(priorityStyle('not-a-band').band, 'low');
  assert.equal(priorityStyle(80).cssClass, 'prio-urgent');
  assert.deepEqual(priorityStyle('medium'), { band: 'medium', label: 'Medium', cssClass: 'prio-medium', color: 'var(--accent)' });
});

test('formatEpss shows percentages, "<0.1%" for tiny values and n/a for missing or out-of-range data', () => {
  for (const v of [null, undefined, '', 'abc', -0.1, 1.1]) assert.equal(formatEpss(v), 'n/a', String(v));
  assert.equal(formatEpss(0), '0.0%');
  assert.equal(formatEpss(0.0005), '<0.1%');
  assert.equal(formatEpss(0.0123), '1.2%');
  assert.equal(formatEpss(0.5), '50%');
  assert.equal(formatEpss(1), '100%');
});

test('safeHttpUrl only lets http(s) through', () => {
  assert.equal(safeHttpUrl('https://nvd.nist.gov/x'), 'https://nvd.nist.gov/x');
  assert.equal(safeHttpUrl('http://a.test'), 'http://a.test');
  for (const bad of ['javascript:alert(1)', 'ftp://x', 'nope', '', null, 5]) assert.equal(safeHttpUrl(bad), '', String(bad));
});

test('flattenFindings fills defaults for sparse vulnerabilities and tolerates missing sections', () => {
  assert.deepEqual(flattenFindings(null), []);
  assert.deepEqual(flattenFindings({ Results: [null, { Target: 'x' }, { Vulnerabilities: null }] }), []);
  const [sparse, rich] = flattenFindings({
    Results: [
      { Vulnerabilities: [{}] },
      {
        Target: 'alpine',
        Vulnerabilities: [{
          VulnerabilityID: 'CVE-1', PkgName: 'openssl', InstalledVersion: '1', FixedVersion: '2', Severity: 'high', Title: 'T',
          PrimaryURL: 'javascript:x', fix_available: false, epss: 0.2, epss_percentile: 0.9, kev: true, priority: '55', suppressed: true, suppression: { id: 1 },
        }],
      },
    ],
  });
  assert.deepEqual(sparse, {
    key: 'undefined|undefined|undefined|undefined', target: '', targetType: '', layer: 'app', id: '', pkg: '', installed: '', fixed: '', severity: 'UNKNOWN', title: '', url: '',
    fix: false, epss: null, percentile: null, kev: false, priority: null, suppressed: false, suppression: null,
  });
  assert.equal(classifyTargetLayer({ Class: 'os-pkgs', Type: 'npm' }), 'os');
  assert.equal(classifyTargetLayer({ Class: 'lang-pkgs', Type: 'alpine' }), 'app');
  assert.equal(classifyTargetLayer({ Type: 'alpine' }), 'os');
  assert.equal(classifyTargetLayer({ Type: 'gobinary' }), 'app');
  const layerSample = [
    { id: 'CVE-OS', pkg: 'musl', title: 'os', fix: true, suppressed: false, layer: 'os' },
    { id: 'CVE-APP', pkg: 'lodash', title: 'app', fix: false, suppressed: false, layer: 'app' },
  ];
  assert.deepEqual(countByLayer(layerSample), { all: 2, os: 1, app: 1 });
  assert.deepEqual(filterFindings(layerSample, { layer: 'os' }).map((f) => f.id), ['CVE-OS']);
  assert.deepEqual(filterFindings(layerSample, { layer: 'app' }).map((f) => f.id), ['CVE-APP']);
  assert.equal(rich.fix, false, 'an explicit fix_available wins over FixedVersion');
  assert.equal(rich.priority, 55);
  assert.equal(rich.url, '');
  assert.equal(rich.kev, true);
  assert.equal(rich.suppression.id, 1);
  assert.equal(flattenFindings({ Results: [{ Vulnerabilities: [{ FixedVersion: '1' }] }] })[0].fix, true);
  assert.equal(flattenFindings({ Results: [{ Vulnerabilities: [{ priority: null }] }] })[0].priority, null);
  assert.equal(flattenFindings({ Results: [{ Vulnerabilities: [{ priority: 0 }] }] })[0].priority, 0);
});

test('sortFindings: priority first, then severity, then id and package', () => {
  const f = (id, over = {}) => ({ id, pkg: 'p', severity: 'LOW', priority: null, ...over });
  const sorted = sortFindings([f('b'), f('a'), f('c', { severity: 'CRITICAL' }), f('d', { priority: 10 }), f('e', { priority: 90 })]).map((x) => x.id);
  assert.deepEqual(sorted, ['e', 'd', 'c', 'a', 'b']);
  assert.deepEqual(sortFindings([f('x', { pkg: 'z' }), f('x', { pkg: 'a' })]).map((x) => x.pkg), ['a', 'z']);
});

test('filterFindings hides suppressed findings, filters by fix and text', () => {
  const list = [
    { id: 'CVE-1', pkg: 'openssl', title: 'bad', fix: true, suppressed: false },
    { id: 'CVE-2', pkg: 'zlib', title: 'worse', fix: false, suppressed: false },
    { id: 'CVE-3', pkg: 'curl', title: 'quiet', fix: true, suppressed: true },
  ];
  const ids = (opts) => filterFindings(list, opts).map((f) => f.id);
  assert.deepEqual(ids(), ['CVE-1', 'CVE-2']);
  assert.deepEqual(ids({ showSuppressed: true }), ['CVE-1', 'CVE-2', 'CVE-3']);
  assert.deepEqual(ids({ fixableOnly: true }), ['CVE-1']);
  assert.deepEqual(ids({ query: ' ZLIB ' }), ['CVE-2']);
  assert.deepEqual(ids({ query: 'nothing' }), []);
});

test('parseScanResult summarises a report, skipping suppressed findings, and reports failures', () => {
  const report = {
    Results: [{ Target: 't', Vulnerabilities: [
      { VulnerabilityID: 'A', Severity: 'CRITICAL', FixedVersion: '1', kev: true },
      { VulnerabilityID: 'B', Severity: 'LOW' },
      { VulnerabilityID: 'C', Severity: 'HIGH', suppressed: true },
    ] }],
  };
  const ok = parseScanResult({ created_at: 'c', image_digest: 'd', db_updated_at: 'u', suppressed_count: '2', result: JSON.stringify(report) });
  assert.deepEqual([ok.createdAt, ok.imageDigest, ok.dbUpdatedAt, ok.suppressedCount], ['c', 'd', 'u', 2]);
  assert.deepEqual([ok.total, ok.fixable, ok.kev, ok.counts.CRITICAL, ok.counts.LOW, ok.counts.HIGH], [2, 1, 1, 1, 1, 0]);
  assert.equal(ok.error, '');
  assert.equal(parseScanResult({ result: '{not json' }).error, 'The stored scan result is unreadable.');
  assert.equal(parseScanResult({ result: JSON.stringify({ Error: 'trivy crashed' }) }).error, 'trivy crashed');
  const empty = parseScanResult(undefined);
  assert.deepEqual([empty.createdAt, empty.imageDigest, empty.dbUpdatedAt, empty.suppressedCount, empty.data, empty.total], ['', '', '', 0, {}, 0]);
  assert.deepEqual(parseScanResult({ result: '5' }).data, 5, 'a stored scalar is kept as the data');
  assert.deepEqual(parseScanResult({ result: '0' }).data, 0);
});

test('diff helpers: signs, classes, labels, counts, summary and emptiness', () => {
  assert.deepEqual(DIFF_KINDS, ['new', 'fixed', 'unchanged']);
  assert.deepEqual(DIFF_KINDS.map(diffSign), ['+', '\u2212', '=']);
  assert.deepEqual(DIFF_KINDS.map(diffClass), ['diff-new', 'diff-fixed', 'diff-same']);
  assert.deepEqual(DIFF_KINDS.map(diffLabel), ['New', 'Fixed', 'Unchanged']);
  assert.equal(diffSign('other'), '');
  assert.equal(diffClass('other'), '');
  assert.equal(diffLabel('other'), 'other');
  assert.deepEqual(diffCounts(undefined), { new: 0, fixed: 0, unchanged: 0 });
  assert.deepEqual(diffCounts({ counts: { new: 2, fixed: 'x' }, fixed: [1, 2, 3], unchanged: [1] }), { new: 2, fixed: 3, unchanged: 1 });
  assert.equal(summarizeDiff({ counts: { new: 3, fixed: 2, unchanged: 12 } }), '3 new, 2 fixed, 12 unchanged');
  assert.equal(diffIsEmpty({ counts: { new: 0, fixed: 0, unchanged: 9 } }), true);
  assert.equal(diffIsEmpty({ new: [1] }), false);
  assert.equal(diffIsEmpty(null), true);
});

test('diffRows flattens a diff with display fields and optional unchanged rows', () => {
  const diff = {
    new: [{ vulnerability_id: 'N', package: 'p', installed_version: '1', severity: 'high', title: 'T', primary_url: 'https://x.test', priority: 70, kev: true, epss: 0.5, fix_available: true, fixed_version: '2' }],
    fixed: [{ vulnerability_id: 'F', package: 'q', installed_version: '1' }],
    unchanged: [{ vulnerability_id: 'U', package: 'r', installed_version: '3', primary_url: 'javascript:x', priority: 'high' }],
  };
  const rows = diffRows(diff);
  assert.deepEqual(rows.map((r) => [r.kind, r.sign, r.cls, r.id]), [['new', '+', 'diff-new', 'N'], ['fixed', '\u2212', 'diff-fixed', 'F']]);
  assert.deepEqual([rows[0].severity, rows[0].url, rows[0].priority, rows[0].kev, rows[0].epss, rows[0].fix, rows[0].fixed], ['HIGH', 'https://x.test', 70, true, 0.5, true, '2']);
  assert.deepEqual([rows[1].severity, rows[1].title, rows[1].url, rows[1].priority, rows[1].kev, rows[1].epss, rows[1].fix, rows[1].fixed], ['UNKNOWN', '', '', null, false, null, false, '']);
  const all = diffRows(diff, { showUnchanged: true });
  assert.equal(all.length, 3);
  assert.deepEqual([all[2].kind, all[2].url, all[2].priority, all[2].key], ['unchanged', '', null, 'unchanged|U|r|3']);
  assert.deepEqual(diffRows(null), []);
});

test('history helpers: digests, default pair, compare picks and status labels', () => {
  assert.equal(formatDigest('sha256:0123456789abcdef0123456789'), 'sha256:0123456789ab\u2026');
  assert.equal(formatDigest('sha256:short'), 'sha256:short');
  assert.equal(formatDigest(null), '');
  assert.equal(pickDefaultPair(undefined), null);
  assert.equal(pickDefaultPair([{ id: 3, status: 'ok' }, { id: 2, status: 'error' }]), null);
  assert.deepEqual(pickDefaultPair([{ id: 5, status: 'ok' }, { id: 4, status: 'error' }, { id: 3, status: 'ok' }, { id: 1, status: 'ok' }]), { from: 3, to: 5 });
  assert.deepEqual(toggleComparePick([], 4), [4]);
  assert.deepEqual(toggleComparePick([4], 2), [2, 4]);
  assert.deepEqual(toggleComparePick([2, 4], 9), [4, 9], 'a third pick drops the oldest');
  assert.deepEqual(toggleComparePick([2, 4], 2), [4]);
  assert.equal(scanStatusLabel({ status: 'error' }), 'Failed');
  assert.equal(scanStatusLabel({ counts: { total: 7 } }), '7 findings');
  assert.equal(scanStatusLabel(undefined), '0 findings');
});

test('validateSuppression explains every invalid field and accepts a good form', () => {
  const good = { vulnId: 'CVE-2024-1234', reason: 'accepted risk', days: 30, scope: 'image', image: 'nginx' };
  assert.deepEqual(validateSuppression(good), { ok: true, errors: {} });
  assert.match(validateSuppression({ ...good, vulnId: 'x' }).errors.vulnId, /vulnerability ID/);
  assert.match(validateSuppression({ ...good, vulnId: undefined }).errors.vulnId, /vulnerability ID/);
  assert.equal(validateSuppression({ ...good, reason: ' a ' }).errors.reason, 'A reason is required.');
  assert.equal(validateSuppression({ ...good, reason: undefined }).errors.reason, 'A reason is required.');
  assert.equal(validateSuppression({ ...good, reason: 'x'.repeat(501) }).errors.reason, 'Keep the reason under 500 characters.');
  for (const days of [0, 366, 1.5, 'x']) assert.equal(validateSuppression({ ...good, days }).errors.days, 'Choose between 1 and 365 days.', String(days));
  assert.equal(validateSuppression({ ...good, scope: 'team' }).errors.scope, 'Unknown scope.');
  assert.equal(validateSuppression({ ...good, scope: 'global' }).errors.scope, 'Only administrators can suppress everywhere.');
  assert.equal(validateSuppression({ ...good, scope: 'global' }, { isAdmin: true }).ok, true);
  assert.equal(validateSuppression({ ...good, image: ' ' }).errors.scope, 'An image is required.');
  assert.equal(validateSuppression({ ...good, scope: undefined, image: undefined }).errors.scope, 'An image is required.');
  assert.equal(validateSuppression({ ...good, owner: 'x'.repeat(101) }).errors.owner, 'Keep the owner under 100 characters.');
});

test('suppression form, labels, targets and request body', () => {
  assert.deepEqual(newSuppressionForm(), { vulnId: '', scope: 'image', image: '', reason: '', days: 30, owner: '' });
  assert.deepEqual(newSuppressionForm({ vulnId: 'CVE-1', image: 'nginx', scope: 'global' }), { vulnId: 'CVE-1', scope: 'global', image: 'nginx', reason: '', days: 30, owner: '' });
  assert.deepEqual(['GLOBAL', 'team', 'image', 'weird', null].map(suppressionScopeLabel), ['Global', 'Team', 'Image', 'Image', 'Image']);
  assert.equal(suppressionTarget({ scope: 'global' }), 'Every image');
  assert.equal(suppressionTarget({ scope: 'team', team_id: 4 }), 'Team #4');
  assert.equal(suppressionTarget({ scope: 'team' }), 'One team');
  assert.equal(suppressionTarget({ scope: 'image', image: 'nginx' }), 'nginx');
  assert.equal(suppressionTarget({}), 'One image');
  assert.equal(suppressionTarget(null), 'One image');
  assert.deepEqual(suppressionBody({ vulnId: ' cve-1 ', reason: ' a   b ', days: '7', image: ' nginx ', owner: ' me ' }), {
    vuln_id: 'CVE-1', scope: 'image', reason: 'a b', expires_in_days: 7, image: 'nginx', owner: 'me',
  });
  assert.deepEqual(suppressionBody({ vulnId: 'cve-2', scope: 'global', reason: 'r', days: 1, image: 'ignored', owner: '  ' }), { vuln_id: 'CVE-2', scope: 'global', reason: 'r', expires_in_days: 1 });
});

test('expiry helpers and suppression filtering', () => {
  assert.equal(isSuppressionExpired({ expired: true }), true);
  assert.equal(isSuppressionExpired({ expires_at: new Date(NOW - 1).toISOString() }, NOW), true);
  assert.equal(isSuppressionExpired({ expires_at: new Date(NOW + DAY).toISOString() }, NOW), false);
  assert.equal(isSuppressionExpired({}, NOW), false);
  assert.equal(isSuppressionExpired(null, NOW), false);
  assert.equal(daysUntil('garbage', NOW), null);
  assert.equal(daysUntil(new Date(NOW + 1.2 * DAY).toISOString(), NOW), 2);
  assert.equal(expiryLabel('garbage', NOW), '');
  assert.equal(expiryLabel(new Date(NOW - 3 * DAY).toISOString(), NOW), 'expired 3 days ago');
  assert.equal(expiryLabel(new Date(NOW - 1000).toISOString(), NOW), 'expired yesterday');
  assert.equal(expiryLabel(new Date(NOW + 1000).toISOString(), NOW), 'expires today');
  assert.equal(expiryLabel(new Date(NOW + 1.5 * DAY).toISOString(), NOW), 'expires tomorrow');
  assert.equal(expiryLabel(new Date(NOW + 12.5 * DAY).toISOString(), NOW), 'expires in 12 days');

  const list = [
    { vuln_id: 'CVE-1', image: 'nginx', scope: 'image', reason: 'r1', expires_at: new Date(NOW + DAY).toISOString() },
    { vuln_id: 'CVE-2', scope: 'Global', owner: 'alice', expires_at: new Date(NOW - DAY).toISOString() },
    { vuln_id: 'CVE-3', scope: 'team', created_by: 'bob' },
  ];
  const ids = (opts) => filterSuppressions(list, opts, NOW).map((s) => s.vuln_id);
  assert.deepEqual(ids(), ['CVE-1', 'CVE-3']);
  assert.deepEqual(ids({ includeExpired: true }), ['CVE-1', 'CVE-2', 'CVE-3']);
  assert.deepEqual(ids({ scope: 'GLOBAL', includeExpired: true }), ['CVE-2']);
  assert.deepEqual(ids({ query: ' ALICE ', includeExpired: true }), ['CVE-2']);
  assert.deepEqual(ids({ query: 'bob' }), ['CVE-3']);
  assert.deepEqual(ids({ query: 'nginx' }), ['CVE-1']);
  assert.deepEqual(ids({ query: null, scope: null }), ['CVE-1', 'CVE-3']);
  assert.deepEqual(filterSuppressions(null), []);
});

test('reportUrl and downloadName', () => {
  assert.equal(reportUrl(), '/api/scans/report?format=csv');
  assert.equal(reportUrl({ format: 'json', fixableOnly: true, includeSuppressed: true, image: 'nginx:1' }), '/api/scans/report?format=json&fixable=1&include_suppressed=1&image=nginx%3A1');
  assert.equal(reportUrl({ format: 'xml' }), '/api/scans/report?format=csv');
  assert.equal(downloadName('scan', 'csv', new Date('2026-06-03T23:59:59Z')), 'scan-2026-06-03.csv');
  assert.match(downloadName('sbom', 'json'), /^sbom-\d{4}-\d{2}-\d{2}\.json$/);
});

test('parseVexText accepts a JSON object within the size limit', () => {
  assert.deepEqual(parseVexText('{"a":1}'), { ok: true, doc: { a: 1 } });
  assert.deepEqual(parseVexText('{}', MAX_VEX_BYTES + 1), { ok: false, error: 'The file is larger than 1 MiB.' });
  assert.equal(parseVexText('{"a":1}', MAX_VEX_BYTES).ok, true);
  assert.equal(parseVexText('{nope').error, 'The file is not valid JSON.');
  for (const text of ['[1]', 'null', '5']) assert.equal(parseVexText(text).error, 'An OpenVEX document is a JSON object.', text);
  assert.equal(parseVexText(undefined).error, 'The file is not valid JSON.');
});

test('vexImportSummary describes created and skipped statements', () => {
  assert.equal(vexImportSummary(undefined), 'The document had no statements to import.');
  assert.equal(vexImportSummary({ created: 0, skipped: [] }), 'The document had no statements to import.');
  assert.equal(vexImportSummary({ created: 1 }), 'Created 1 suppression.');
  assert.equal(vexImportSummary({ created: 3, skipped: ['a', 'b'] }), 'Created 3 suppressions; 2 skipped.');
  assert.equal(vexImportSummary({ created: 0, skipped: ['a'] }), 'Created 0 suppressions; 1 skipped.');
});

test('intelSummary: never downloaded, fresh and stale exploit data', () => {
  const never = intelSummary({ updated_at: '0001-01-01T00:00:00Z', last_error: 'boom' }, NOW);
  assert.deepEqual([never.tone, never.error], ['warn', 'boom']);
  assert.match(never.text, /has not been downloaded yet/);
  assert.equal(intelSummary(undefined, NOW).error, '');
  assert.equal(intelSummary({ last_error: 5 }, NOW).error, '');
  const fresh = intelSummary({ updated_at: new Date(NOW - 3600_000).toISOString(), entries: 1234567, kev_entries: 12 }, NOW);
  assert.equal(fresh.tone, 'ok');
  assert.match(fresh.text, /^Exploit data \(EPSS and KEV\) updated .*: 1,234,567 CVEs tracked, 12 known exploited\.$/);
  const stale = intelSummary({ updated_at: new Date(NOW - 100 * 3600_000).toISOString() }, NOW);
  assert.equal(stale.tone, 'warn');
  assert.match(stale.text, /^Exploit data is out of date \(last updated .*\): 0 CVEs tracked, 0 known exploited\.$/);
});
