import './helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { secureStorage } from '../src/utils/storage.js';

// The preference is read once when the module first loads, so it is stored before the first import.
// (The module is deliberately not re-imported with a query string: coverage tools would then see
// several copies of the same file and mix up their numbers.)
secureStorage.setItem('theme', 'dark');
const { sharedState, initThemeListener } = await import('../src/utils/sharedState.js');

test('a stored dark preference is applied when the module loads', () => {
  assert.equal(sharedState.themePreference, 'dark');
  assert.equal(sharedState.theme, 'dark');
  assert.equal(document.documentElement.getAttribute('data-theme'), 'dark');
});

test('initThemeListener is a no-op outside a browser', () => {
  const realWindow = globalThis.window;
  globalThis.window = undefined;
  try {
    const stop = initThemeListener();
    assert.equal(typeof stop, 'function');
    assert.equal(stop(), undefined);
  } finally {
    globalThis.window = realWindow;
  }
});
