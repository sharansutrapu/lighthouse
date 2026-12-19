import assert from 'node:assert/strict';
import { test, before } from 'node:test';

let sharedState;
let showToast;
let formatBytes;

before(async () => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  ({ sharedState, showToast, formatBytes } = await import('../src/utils/sharedState.js'));
});

test('formatBytes handles zero, fractions, invalid input and very large values', () => {
  assert.equal(formatBytes(0), '0B');
  assert.equal(formatBytes(-5), '0B');
  assert.equal(formatBytes(NaN), '0B');
  assert.equal(formatBytes(undefined), '0B');
  assert.equal(formatBytes('abc'), '0B');
  assert.equal(formatBytes(0.5), '0.5B');
  assert.equal(formatBytes(1), '1B');
  assert.equal(formatBytes(1536), '1.5KB');
  assert.equal(formatBytes('2048'), '2KB');
  assert.equal(formatBytes(5 * 1024 ** 4), '5TB');
  assert.equal(formatBytes(3 * 1024 ** 5), '3PB');
  assert.equal(formatBytes(2048 * 1024 ** 5), '2048PB');
  assert.ok(!formatBytes(1e30).includes('undefined'));
});

test('a newer toast is not hidden by the timer of an earlier one', (context) => {
  context.mock.timers.enable({ apis: ['setTimeout'] });

  showToast('First', 'one', 'success');
  context.mock.timers.tick(3000);
  showToast('Second', 'two', 'error');
  assert.equal(sharedState.toast.title, 'Second');

  context.mock.timers.tick(1500);
  assert.equal(sharedState.toast.visible, true, 'the first toast timer must not hide the second');

  context.mock.timers.tick(2600);
  assert.equal(sharedState.toast.visible, false);
});
