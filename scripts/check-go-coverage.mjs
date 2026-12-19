// Fails the build when Go statement coverage drops below the minimums in
// .github/coverage-thresholds.json.
//
//   go test ./... -count=1 -cover | tee go-test.txt
//   node scripts/check-go-coverage.mjs go-test.txt
//
// Every package that reports coverage needs a minimum (its own entry, else
// "default"); a package listed in the file that reports nothing also fails, so a
// deleted test or a renamed package cannot silently lower the bar.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const COVERAGE_LINE = /^ok\s+(\S+)\s+\S+\s+coverage:\s+([\d.]+)% of statements/;

export function parseGoCoverage(text) {
  const result = new Map();
  for (const line of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const match = COVERAGE_LINE.exec(line);
    if (match) result.set(match[1], Number(match[2]));
  }
  return result;
}

export function checkCoverage(coverage, thresholds) {
  const { packages = {}, default: fallback = 0 } = thresholds;
  const failures = [];
  const rows = [];
  for (const [pkg, actual] of [...coverage].sort(([a], [b]) => a.localeCompare(b))) {
    const minimum = packages[pkg] ?? fallback;
    const ok = actual >= minimum;
    rows.push({ pkg, actual, minimum, ok });
    if (!ok) failures.push(`${pkg}: ${actual.toFixed(1)}% is below the minimum of ${minimum}%`);
  }
  for (const pkg of Object.keys(packages)) {
    if (!coverage.has(pkg)) failures.push(`${pkg}: no coverage was reported (tests failed or the package was removed)`);
  }
  return { rows, failures };
}

function main() {
  const [outputFile] = process.argv.slice(2);
  if (!outputFile) {
    console.error('usage: node scripts/check-go-coverage.mjs <go-test-output.txt>');
    process.exit(2);
  }
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const thresholds = JSON.parse(readFileSync(resolve(root, '.github/coverage-thresholds.json'), 'utf8')).go;
  const { rows, failures } = checkCoverage(parseGoCoverage(readFileSync(outputFile, 'utf8')), thresholds);
  for (const row of rows) {
    console.log(`${row.ok ? 'ok  ' : 'FAIL'} ${row.pkg.padEnd(24)} ${row.actual.toFixed(1).padStart(5)}%  (minimum ${row.minimum}%)`);
  }
  if (failures.length) {
    for (const failure of failures) console.error(`::error::${failure}`);
    process.exit(1);
  }
  console.log('Go coverage meets every minimum.');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
