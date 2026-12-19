// Opt-in browser-like globals for component tests. Import this module FIRST in a
// component test (before anything from src/) so modules that look at `window`,
// `document` or `localStorage` while loading see the jsdom environment.
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body><div id="app"></div></body></html>', {
  url: 'http://localhost:8000/',
  pretendToBeVisual: true,
});
const win = dom.window;

for (const key of Object.getOwnPropertyNames(win)) {
  if (key in globalThis) continue;
  try {
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value: win[key] });
  } catch {
    // some window properties are not redefinable; skip them
  }
}
for (const key of ['window', 'document', 'navigator', 'localStorage', 'sessionStorage', 'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame']) {
  const value = key === 'window' ? win : win[key];
  Object.defineProperty(globalThis, key, {
    configurable: true,
    writable: true,
    value: typeof value === 'function' ? value.bind(win) : value,
  });
}
// Node defines these too, but dispatchEvent only accepts jsdom's own classes.
for (const key of ['Event', 'EventTarget', 'CustomEvent', 'MessageEvent']) {
  Object.defineProperty(globalThis, key, { configurable: true, writable: true, value: win[key] });
}

// jsdom has no layout, so offsetParent is always null; focus helpers rely on it.
Object.defineProperty(win.HTMLElement.prototype, 'offsetParent', {
  configurable: true,
  get() {
    return this.parentNode;
  },
});
win.HTMLElement.prototype.scrollIntoView = function scrollIntoView() {};
win.matchMedia = win.matchMedia || (() => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }));
globalThis.matchMedia = win.matchMedia;
globalThis.ResizeObserver = globalThis.ResizeObserver || class { observe() {} unobserve() {} disconnect() {} };
globalThis.IntersectionObserver = globalThis.IntersectionObserver || class { observe() {} unobserve() {} disconnect() {} };

export function resetDom() {
  win.document.body.innerHTML = '<div id="app"></div>';
  win.localStorage.clear();
  win.sessionStorage.clear();
}
