import './helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { globToRegExp, transformGlob } from './helpers/viteGlob.mjs';

const stubsDir = fileURLToPath(new URL('./helpers/stubs/', import.meta.url));
const fakeFile = path.join(stubsDir, 'importer.js');
const evaluate = (code) => new Function(`return ${code.replace(/;\s*$/, '')}`)();
// The loader would rewrite a literal glob call in this file, so tests write GLOB( instead.
const tf = (source, file = fakeFile) => transformGlob(source.replaceAll('GLOB(', `${'import.meta'}.glob(`), file);

test('globToRegExp understands *, **, ? and {a,b}', () => {
  assert.ok(globToRegExp('/a/*/index.js').test('/a/x/index.js'));
  assert.ok(!globToRegExp('/a/*/index.js').test('/a/x/y/index.js'));
  assert.ok(globToRegExp('/a/**/index.js').test('/a/x/y/index.js'));
  assert.ok(globToRegExp('/a/**/index.js').test('/a/index.js'));
  assert.ok(globToRegExp('/a/file?.js').test('/a/file1.js'));
  assert.ok(!globToRegExp('/a/file?.js').test('/a/file12.js'));
  assert.ok(globToRegExp('/a/*.{js,mjs}').test('/a/x.mjs'));
  assert.ok(!globToRegExp('/a/*.{js,mjs}').test('/a/x.vue'));
  assert.ok(!globToRegExp('/a/x.js').test('/a/xajs'), 'dots are literal');
});

test('source without import.meta.glob is returned untouched', () => {
  const source = 'export const x = 1;\n';
  assert.equal(transformGlob(source, fakeFile), source);
});

test('lazy globs become loader functions keyed like Vite', async () => {
  const out = tf("export const m = GLOB('./*.mjs');");
  const table = evaluate(out.replace('export const m = ', ''));
  assert.deepEqual(Object.keys(table), ['./chartjs.mjs', './vue-chartjs.mjs', './xterm-addon-fit.mjs', './xterm.mjs']);
  assert.equal(typeof table['./chartjs.mjs'], 'function');
  const mod = await table['./chartjs.mjs']();
  assert.equal(typeof mod.Chart.register, 'function');
});

test('the import option selects one export of a lazy module', async () => {
  const out = tf("const m = GLOB('./xterm-addon-fit.mjs', { import: 'FitAddon' });");
  const table = evaluate(out.replace('const m = ', ''));
  const FitAddon = await table['./xterm-addon-fit.mjs']();
  assert.equal(typeof new FitAddon().fit, 'function');
});

test('arrays of patterns merge and "!" patterns exclude, without changing the line count', () => {
  const source = "\nconst m = GLOB(['./x*.mjs', './c*.mjs', '!./xterm-addon-fit.mjs']);\nexport default m;\n";
  const out = tf(source);
  assert.equal(out.split('\n').length, source.split('\n').length);
  const table = evaluate(out.split('\n')[1].replace('const m = ', ''));
  assert.deepEqual(Object.keys(table), ['./chartjs.mjs', './xterm.mjs']);
});

test('eager globs import their modules with top-level await, only when no mock is installed', async () => {
  const out = tf("export const m = GLOB('./x*.mjs', { eager: true });");
  assert.equal(out.trim().split('\n').length, 1, 'nothing is appended, so the lines do not shift');
  assert.match(out, /"\.\/xterm-addon-fit\.mjs": \(await import\("file:\/\/\/.*xterm-addon-fit\.mjs"\)\), "\.\/xterm\.mjs": \(await import\(/);
  const run = new (Object.getPrototypeOf(async () => {}).constructor)('globalThis', `${out.replace('export ', '')}; return m;`);
  const real = await run({});
  assert.deepEqual(Object.keys(real), ['./xterm-addon-fit.mjs', './xterm.mjs']);
  assert.equal(typeof real['./xterm.mjs'].Terminal, 'function');
  const mocked = {};
  const untouched = await run({ __lhGlobMocks: { 'tests/helpers/stubs/importer.js': mocked } });
  assert.equal(untouched, mocked);
});

test('eager globs with import: "default" read the default export', () => {
  const out = tf("const m = GLOB('./xterm.mjs', { eager: true, import: 'default' });");
  assert.match(out, /"\.\/xterm\.mjs": \(await import\("file:[^)]*xterm\.mjs"\)\)\["default"\]/);
});

test('patterns starting with / are rooted at the project and keys keep the leading /', () => {
  const out = tf("const m = GLOB('/tests/helpers/stubs/chart*.mjs');");
  assert.deepEqual(Object.keys(evaluate(out.replace('const m = ', ''))), ['/tests/helpers/stubs/chartjs.mjs']);
});

test('a pattern with no match yields an empty table', () => {
  const out = tf("const m = GLOB('./nothing/*.js');");
  assert.deepEqual(evaluate(out.replace('const m = ', '')), {});
});

test('globalThis.__lhGlobMocks replaces the table for that module', () => {
  const out = tf("const m = GLOB('./*.mjs');");
  const run = new Function('globalThis', `${out}; return m;`);
  const mocked = { './fake.js': { default: 1 } };
  assert.equal(run({ __lhGlobMocks: { 'tests/helpers/stubs/importer.js': mocked } }), mocked);
  assert.equal(Object.keys(run({})).length, 4);
});

test('the real feature registry loads through the loader and lists every feature folder', async () => {
  const { features, featureNav, featureRoutes } = await import('../src/features/registry.js');
  const dir = fileURLToPath(new URL('../src/features/', import.meta.url));
  const expected = readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isDirectory() && existsSync(path.join(dir, e.name, 'index.js')))
    .map((e) => e.name)
    .sort();
  assert.deepEqual(features.map((f) => f.id).sort(), expected);
  assert.ok(featureNav.length > 0);
  assert.ok(featureRoutes.length > 0);
});

test('xterm, its fit addon, chart.js and vue-chartjs resolve to recording fakes', async () => {
  const { Terminal } = await import('@xterm/xterm');
  const { FitAddon } = await import('@xterm/addon-fit');
  const { Chart } = await import('chart.js');
  const { Line } = await import('vue-chartjs');
  globalThis.__terminals = [];
  const term = new Terminal({ cols: 10, rows: 3 });
  term.write(5);
  term.resize(20, 4);
  term.reset();
  assert.equal(globalThis.__terminals[0], term);
  assert.deepEqual([term.cols, term.rows, term.resets, term.writes], [20, 4, 1, []]);
  new FitAddon().fit();
  assert.equal(globalThis.__fitCalls, 1);
  assert.equal(typeof Chart.register, 'function');
  assert.equal(Line.name, 'Line');
  delete globalThis.__terminals;
  delete globalThis.__xterms;
  delete globalThis.__fitCalls;
});
