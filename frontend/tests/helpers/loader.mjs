// Node ESM loader that lets `node --test` import the app's Vue single-file
// components without Vite: .vue files are compiled with @vue/compiler-sfc,
// stylesheets/assets are stubbed, extensionless relative imports (which Vite
// resolves) are resolved like a bundler would, `import.meta.glob` is expanded
// and xterm / chart.js are replaced by fakes.
import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { transformGlob, HAS_GLOB } from './viteGlob.mjs';

const require = createRequire(import.meta.url);
const sfc = require('vue/compiler-sfc');

const ASSET = /\.(css|svg|png|jpe?g|gif|webp|woff2?|ttf)(\?.*)?$/;
const SUFFIXES = ['.js', '.mjs', '.vue', '/index.js', '/index.mjs'];
const STUB = 'data:text/javascript,export default "";';

// Browser-only libraries are replaced by recording fakes (see stubs/). A test can
// still register its own hook for the same specifier; hooks registered later win.
const stubFile = (name) => pathToFileURL(fileURLToPath(new URL(`./stubs/${name}`, import.meta.url))).href;
const LIBRARY_STUBS = {
  '@xterm/xterm': stubFile('xterm.mjs'),
  '@xterm/addon-fit': stubFile('xterm-addon-fit.mjs'),
  'chart.js': stubFile('chartjs.mjs'),
  'vue-chartjs': stubFile('vue-chartjs.mjs'),
};

export async function resolve(specifier, context, nextResolve) {
  if (ASSET.test(specifier)) return { url: STUB, shortCircuit: true };
  if (LIBRARY_STUBS[specifier]) return { url: LIBRARY_STUBS[specifier], shortCircuit: true };
  try {
    return await nextResolve(specifier, context);
  } catch (err) {
    const relative = specifier.startsWith('./') || specifier.startsWith('../');
    if (!relative || (err.code !== 'ERR_MODULE_NOT_FOUND' && err.code !== 'ERR_UNSUPPORTED_DIR_IMPORT')) throw err;
    for (const suffix of SUFFIXES) {
      try {
        return await nextResolve(specifier + suffix, context);
      } catch {
        // try the next suffix
      }
    }
    throw err;
  }
}

let counter = 0;

function inlineMap(map) {
  if (!map) return '';
  return `\n//# sourceMappingURL=data:application/json;base64,${Buffer.from(JSON.stringify(map)).toString('base64')}`;
}

function compileSfc(source, filename) {
  const id = `sfc${counter++}`;
  const { descriptor, errors } = sfc.parse(source, { filename });
  if (errors.length) throw errors[0];
  const hasScript = descriptor.script || descriptor.scriptSetup;
  let code = 'const __sfc__ = {};';
  let map = null;
  if (hasScript) {
    const script = sfc.compileScript(descriptor, { id, inlineTemplate: !!descriptor.scriptSetup, genDefaultAs: '__sfc__' });
    code = script.content;
    map = script.map;
  }
  if (!descriptor.scriptSetup && descriptor.template) {
    const tpl = sfc.compileTemplate({ source: descriptor.template.content, filename, id });
    if (tpl.errors.length) throw tpl.errors[0];
    code += `\n${tpl.code.replace('export function render', 'function render')}\n__sfc__.render = render;`;
  }
  // The source map keeps stack traces and coverage reports pointing at the .vue file.
  return `${code}\nexport default __sfc__;${inlineMap(map)}\n`;
}

export async function load(url, context, nextLoad) {
  if (url.endsWith('.vue')) {
    const filename = fileURLToPath(url);
    const source = await readFile(filename, 'utf8');
    return { format: 'module', source: compileSfc(source, filename), shortCircuit: true };
  }
  const result = await nextLoad(url, context);
  if (url.startsWith('file:') && !url.includes('/node_modules/') && result.format === 'module' && result.source) {
    const source = String(result.source);
    if (HAS_GLOB.test(source)) return { ...result, source: transformGlob(source, fileURLToPath(url)) };
  }
  return result;
}
