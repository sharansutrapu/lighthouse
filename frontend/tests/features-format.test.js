import test from 'node:test';
import assert from 'node:assert/strict';
import { timeAgo, formatDuration, severityClass, plural } from '../src/features/_shared/format.js';

test('timeAgo buckets into just now / minutes / hours / days', () => {
  const now = Date.parse('2026-06-10T12:00:00Z');
  assert.equal(timeAgo('2026-06-10T11:59:50Z', now), 'just now');
  assert.equal(timeAgo('2026-06-10T11:55:00Z', now), '5m ago');
  assert.equal(timeAgo('2026-06-10T09:00:00Z', now), '3h ago');
  assert.equal(timeAgo('2026-06-07T12:00:00Z', now), '3d ago');
  assert.equal(timeAgo('2026-06-11T12:00:00Z', now), 'in the future');
  assert.equal(timeAgo('garbage', now), '');
  assert.equal(timeAgo(new Date(now - 120000), now), '2m ago');
});

test('formatDuration', () => {
  assert.equal(formatDuration(850), '850 ms');
  assert.equal(formatDuration(999.7), '1.0 s');
  assert.equal(formatDuration(4200), '4.2 s');
  assert.equal(formatDuration(59990), '1m 00s');
  assert.equal(formatDuration(185000), '3m 05s');
  assert.equal(formatDuration(-1), '');
  assert.equal(formatDuration(NaN), '');
});

test('timeAgo tolerates small clock skew', () => {
  const now = Date.parse('2026-06-10T12:00:00Z');
  assert.equal(timeAgo('2026-06-10T12:00:20Z', now), 'just now');
});

test('severityClass maps levels onto badge classes', () => {
  assert.equal(severityClass('block'), 'badge-error');
  assert.equal(severityClass('failed'), 'badge-error');
  assert.equal(severityClass('denied'), 'badge-error');
  assert.equal(severityClass('warn'), 'badge-warning');
  assert.equal(severityClass('succeeded'), 'badge-success');
  assert.equal(severityClass('dry_run'), 'badge-dim');
  assert.equal(severityClass(undefined), 'badge-dim');
});

test('plural', () => {
  assert.equal(plural(1, 'run'), '1 run');
  assert.equal(plural(3, 'run'), '3 runs');
  assert.equal(plural(2, 'entry', 'entries'), '2 entries');
});
