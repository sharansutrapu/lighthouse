// Runs the frontend tests with Node's built-in coverage and enforces the
// frontend minimums from ../.github/coverage-thresholds.json (the same file the
// Go coverage gate reads), so the numbers live in one place.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const { lines, branches, functions } = JSON.parse(readFileSync(resolve(root, '../.github/coverage-thresholds.json'), 'utf8')).frontend;

const result = spawnSync(
  process.execPath,
  [
    '--import', './tests/helpers/register.mjs',
    '--test',
    '--experimental-test-coverage',
    '--enable-source-maps',
    '--test-coverage-include=src/**',
    // The bootstrap file mounts the whole app and cannot run without a browser.
    '--test-coverage-exclude=src/main.js',
    `--test-coverage-lines=${lines}`,
    `--test-coverage-branches=${branches}`,
    `--test-coverage-functions=${functions}`,
    ...process.argv.slice(2),
  ],
  { cwd: root, stdio: 'inherit' },
);
process.exit(result.status ?? 1);
