import test from 'node:test';
import assert from 'node:assert/strict';
import { presetRange, localInputToISO, toDateTimeLocal, validateRange } from '../src/components/ui/dateRange.js';
import { splitImageRef } from '../src/components/ui/imageRef.js';
import { nextFocusTarget } from '../src/components/ui/useModalA11y.js';

test('toDateTimeLocal formats local wall-clock time without a zone', () => {
  assert.equal(toDateTimeLocal(new Date(2026, 0, 5, 3, 7)), '2026-01-05T03:07');
});

test('presetRange builds local windows', () => {
  const now = new Date(2026, 2, 15, 10, 30);
  assert.deepEqual(presetRange('today', now), { from: '2026-03-15T00:00', to: '2026-03-15T10:30' });
  assert.deepEqual(presetRange('yesterday', now), { from: '2026-03-14T00:00', to: '2026-03-14T23:59' });
  assert.deepEqual(presetRange('7d', now), { from: '2026-03-08T10:30', to: '2026-03-15T10:30' });
  assert.deepEqual(presetRange('30d', now), { from: '2026-02-13T10:30', to: '2026-03-15T10:30' });
  assert.equal(presetRange('nope', now), null);
});

test('localInputToISO converts a local value to the matching instant', () => {
  const value = '2026-03-15T10:30';
  assert.equal(localInputToISO(value), new Date(2026, 2, 15, 10, 30).toISOString());
  assert.equal(localInputToISO(value, true), new Date(2026, 2, 15, 10, 30, 59, 999).toISOString());
  assert.equal(localInputToISO(''), '');
  assert.equal(localInputToISO('garbage'), '');
});

test('validateRange requires both ends in order', () => {
  assert.equal(validateRange('', ''), '');
  assert.match(validateRange('2026-03-15T10:00', ''), /both/);
  assert.match(validateRange('2026-03-16T10:00', '2026-03-15T10:00'), /before/);
  assert.equal(validateRange('2026-03-15T10:00', '2026-03-15T10:00'), '');
});

test('splitImageRef separates the tag only after the last slash', () => {
  assert.deepEqual(splitImageRef('nginx:1.25'), { name: 'nginx', tag: '1.25' });
  assert.deepEqual(splitImageRef('nginx'), { name: 'nginx', tag: 'latest' });
  assert.deepEqual(splitImageRef('registry:5000/team/app'), { name: 'registry:5000/team/app', tag: 'latest' });
  assert.deepEqual(splitImageRef('registry:5000/team/app:v2'), { name: 'registry:5000/team/app', tag: 'v2' });
  assert.deepEqual(splitImageRef('app@sha256:abc'), { name: 'app', tag: 'sha256:abc' });
  assert.deepEqual(splitImageRef(undefined), { name: '', tag: 'latest' });
});

test('nextFocusTarget wraps Tab at the dialog edges', () => {
  const [a, b, c] = [{}, {}, {}];
  const dialog = {};
  const list = [a, b, c];
  assert.equal(nextFocusTarget(list, c, dialog, false), a);
  assert.equal(nextFocusTarget(list, a, dialog, true), c);
  assert.equal(nextFocusTarget(list, dialog, dialog, true), c);
  assert.equal(nextFocusTarget(list, {}, dialog, false), a);
  assert.equal(nextFocusTarget(list, b, dialog, false), null);
  assert.equal(nextFocusTarget([], a, dialog, false), null);
});
