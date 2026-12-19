import test from 'node:test';
import assert from 'node:assert/strict';
import { parseGoCoverage, checkCoverage } from './check-go-coverage.mjs';

const OUTPUT = [
  'ok  \tlighthouse\t12.3s\tcoverage: 91.2% of statements',
  'ok  \tlighthouse/ai\t(cached)\tcoverage: 80.0% of statements',
  'FAIL\tlighthouse/backup\t3.1s',
  'ok  \tlighthouse/cmd/lhctl\t0.5s\tcoverage: [no statements]',
  '?   \tlighthouse/tests\t[no test files]',
].join('\r\n');

test('parseGoCoverage reads package percentages and ignores everything else', () => {
  assert.deepEqual([...parseGoCoverage(OUTPUT)], [['lighthouse', 91.2], ['lighthouse/ai', 80]]);
});

test('parseGoCoverage tolerates a leading byte order mark', () => {
  assert.equal(parseGoCoverage(`\uFEFF${OUTPUT}`).get('lighthouse'), 91.2);
});

test('checkCoverage passes packages at or above their minimum', () => {
  const { failures, rows } = checkCoverage(new Map([['lighthouse', 90], ['lighthouse/ai', 92.5]]), { packages: { lighthouse: 90, 'lighthouse/ai': 92 }, default: 70 });
  assert.deepEqual(failures, []);
  assert.equal(rows.length, 2);
});

test('checkCoverage fails a package below its minimum and applies the default to unlisted ones', () => {
  const { failures } = checkCoverage(new Map([['lighthouse', 89.9], ['lighthouse/new', 60]]), { packages: { lighthouse: 90 }, default: 75 });
  assert.equal(failures.length, 2);
  assert.match(failures[0], /lighthouse: 89\.9% is below the minimum of 90%/);
  assert.match(failures[1], /lighthouse\/new: 60\.0% is below the minimum of 75%/);
});

test('checkCoverage fails when a listed package reports no coverage', () => {
  const { failures } = checkCoverage(new Map(), { packages: { 'lighthouse/vault': 85 }, default: 0 });
  assert.equal(failures.length, 1);
  assert.match(failures[0], /lighthouse\/vault: no coverage was reported/);
});
