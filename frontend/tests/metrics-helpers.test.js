import test from 'node:test';
import assert from 'node:assert/strict';
import {
  formatForecastLabel,
  formatMemoryMB,
  formatRateBytesPerSec,
  formatUptimePct,
  uptimeBadgeClass,
} from '../src/utils/metricsHelpers.js';

test('formatRateBytesPerSec formats B/s, KB/s, MB/s, GB/s accurately', () => {
  assert.equal(formatRateBytesPerSec(0), '0 B/s');
  assert.equal(formatRateBytesPerSec(512), '512 B/s');
  assert.equal(formatRateBytesPerSec(2048), '2.00 KB/s');
  assert.equal(formatRateBytesPerSec(5 * 1024 * 1024), '5.00 MB/s');
});

test('formatUptimePct and uptimeBadgeClass classify uptime windows', () => {
  assert.equal(formatUptimePct(-1), '—');
  assert.equal(formatUptimePct(99.98), '99.98%');
  assert.equal(uptimeBadgeClass(99.9), 'badge-success');
  assert.equal(uptimeBadgeClass(97.2), 'badge-warn');
  assert.equal(uptimeBadgeClass(88.0), 'badge-danger');
});

test('formatForecastLabel and formatMemoryMB format capacity advisor output', () => {
  assert.match(formatForecastLabel({ available: false }), /Insufficient/);
  assert.match(formatForecastLabel({ available: true, days_until_full: 4.2 }), /Critical: disk full in ~4d/);
  assert.match(formatForecastLabel({ available: true, days_until_full: 25 }), /Estimated full in ~25d/);
  assert.equal(formatMemoryMB(400 * 1024 * 1024), '400 MB');
  assert.equal(formatMemoryMB(2 * 1024 * 1024 * 1024), '2.00 GB');
});
