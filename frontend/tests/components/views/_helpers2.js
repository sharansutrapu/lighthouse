import { gate } from './_helpers.js';

// holdNextJson makes the next Response.json() call wait until release() so a test can
// interleave "headers arrived" and "body parsed" deterministically.
export function holdNextJson() {
  const original = Response.prototype.json;
  const g = gate();
  let armed = true;
  Response.prototype.json = async function heldJson(...args) {
    if (armed) {
      armed = false;
      Response.prototype.json = original;
      await g.hold();
    }
    return original.apply(this, args);
  };
  return {
    release: g.release,
    restore() {
      Response.prototype.json = original;
    },
  };
}

// fakeFileReader replaces FileReader with one whose reads fail (onerror) or succeed with `result`.
export function fakeFileReader({ fail = false, result = '' } = {}) {
  const original = globalThis.FileReader;
  globalThis.FileReader = class {
    readAsText() {
      queueMicrotask(() => (fail ? this.onerror?.({}) : this.onload?.({ target: { result } })));
    }
  };
  return () => {
    globalThis.FileReader = original;
  };
}
