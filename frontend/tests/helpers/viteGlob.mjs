// Node implementation of Vite's glob import helper (import.meta + .glob) for the test loader.
// transformGlob() rewrites every call in a module's source into a plain object
// literal, keeping the source on the same lines so stack traces and coverage
// still point at the original code.
//
// Supported: one pattern or an array of patterns (relative to the importing file,
// or rooted at the project with a leading "/"), "!" exclusions, `eager: true`
// (loaded through top-level await, and only when no mock is installed) and the
// `import` option. Lazy calls become `() => import(url)` functions.
//
// Tests can replace a call's result without loading the real modules by setting
// globalThis.__lhGlobMocks['<path of the module relative to the project>'] before the
// module is imported. src/features/registry.js also honours the older
// globalThis.__lhFeatureModules.
import { existsSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const CALL = /import\.meta\.glob\(\s*(\[[^\]]*\]|'[^']*'|"[^"]*"|`[^`$]*`)\s*(?:,\s*(\{[^{}]*\}))?\s*,?\s*\)/g;
const LITERAL = /(['"`])((?:(?!\1).)*)\1/g;
export const HAS_GLOB = /import\.meta\.glob\(/;
const posix = (p) => p.split(path.sep).join('/');

function projectRoot(dir) {
  for (let current = dir; ; current = path.dirname(current)) {
    if (existsSync(path.join(current, 'package.json'))) return current;
    if (path.dirname(current) === current) return dir;
  }
}

export function globToRegExp(pattern) {
  let out = '';
  let depth = 0;
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i];
    if (c === '*') {
      if (pattern[i + 1] !== '*') out += '[^/]*';
      else if (pattern[i + 2] === '/') {
        out += '(?:.*/)?';
        i += 2;
      } else {
        out += '.*';
        i += 1;
      }
    } else if (c === '?') out += '[^/]';
    else if (c === '{') {
      depth += 1;
      out += '(?:';
    } else if (c === '}' && depth > 0) {
      depth -= 1;
      out += ')';
    } else if (c === ',' && depth > 0) out += '|';
    else out += c.replace(/[.+^$()|[\]\\{}]/g, '\\$&');
  }
  return new RegExp(`^${out}$`);
}

function listFiles(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) return [];
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? listFiles(full) : [full];
  });
}

function expand(patterns, fileDir, root) {
  const dirPosix = posix(fileDir);
  const rootPosix = posix(root);
  const found = new Map();
  for (const raw of patterns) {
    const negative = raw.startsWith('!');
    const body = negative ? raw.slice(1) : raw;
    const rooted = body.startsWith('/');
    const absolute = path.posix.join(rooted ? rootPosix : dirPosix, body);
    const segments = absolute.split('/');
    const firstGlob = segments.findIndex((s) => /[*?{]/.test(s));
    const base = firstGlob < 0 ? path.posix.dirname(absolute) : segments.slice(0, firstGlob).join('/');
    const regex = globToRegExp(absolute);
    for (const file of listFiles(base).map(posix)) {
      if (!regex.test(file)) continue;
      let key;
      if (rooted) key = `/${path.posix.relative(rootPosix, file)}`;
      else {
        const rel = path.posix.relative(dirPosix, file);
        key = rel.startsWith('.') ? rel : `./${rel}`;
      }
      if (negative) found.delete(key);
      else found.set(key, file);
    }
  }
  return [...found.entries()].sort(([a], [b]) => a.localeCompare(b));
}

export function transformGlob(source, filename) {
  if (!HAS_GLOB.test(source)) return source;
  const fileDir = path.dirname(filename);
  const root = projectRoot(fileDir);
  const id = posix(path.relative(root, filename));

  return source.replace(CALL, (_, patternArg, optionsArg = '') => {
    const patterns = [...patternArg.matchAll(LITERAL)].map((m) => m[2]);
    const eager = /eager\s*:\s*true/.test(optionsArg);
    const picked = /import\s*:\s*(['"`])([^'"`]+)\1/.exec(optionsArg)?.[2];
    const pick = picked && picked !== '*' ? `[${JSON.stringify(picked)}]` : '';
    const entries = expand(patterns, fileDir, root).map(([key, file]) => {
      const url = JSON.stringify(pathToFileURL(file).href);
      return eager
        ? `${JSON.stringify(key)}: (await import(${url}))${pick}`
        : `${JSON.stringify(key)}: () => import(${url})${pick ? `.then((m) => m${pick})` : ''}`;
    });
    const table = `{ ${entries.join(', ')} }`;
    // Eager modules are imported only when no mock is installed, because loading a
    // feature can have side effects (polling, listeners) that tests must opt into.
    const legacy = id === 'src/features/registry.js' ? ' ?? globalThis.__lhFeatureModules' : '';
    return `(globalThis.__lhGlobMocks?.[${JSON.stringify(id)}]${legacy} ?? ${table})`;
  });
}

