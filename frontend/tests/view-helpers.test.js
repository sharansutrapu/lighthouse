import test from 'node:test';
import assert from 'node:assert/strict';
import { pruneReclaimedBytes } from '../src/utils/pruneHelpers.js';
import { summarizePullStream } from '../src/utils/pullHelpers.js';
import { safeRedirectTarget } from '../src/utils/redirect.js';
import { formatForecastLabel, formatMemoryMBValue } from '../src/utils/metricsHelpers.js';

test('summarizePullStream condenses the pull stream and surfaces in-stream errors', () => {
  const ok = [
    '{"status":"Pulling from library/redis","id":"alpine"}',
    '{"status":"Pulling fs layer","id":"abc"}',
    '{"status":"Downloading","id":"abc","progress":"[=>  ]"}',
    '{"status":"Digest: sha256:123"}',
    '{"status":"Status: Downloaded newer image for redis:alpine"}',
  ].join('\n');
  const done = summarizePullStream(ok);
  assert.equal(done.error, '');
  assert.equal(done.text, 'Pulling from library/redis: alpine\nDigest: sha256:123\nStatus: Downloaded newer image for redis:alpine');
  const failed = summarizePullStream('{"status":"Pulling from x"}\n{"errorDetail":{"message":"denied"},"error":"denied"}');
  assert.equal(failed.error, 'denied');
  assert.deepEqual(summarizePullStream(undefined), { text: '', error: '' });
});

test('pruneReclaimedBytes reads every wrapping of the prune response', () => {
  assert.equal(pruneReclaimedBytes({ Report: { Report: { SpaceReclaimed: 300 } }, Warning: '' }), 300);
  assert.equal(pruneReclaimedBytes({ Report: { SpaceReclaimed: 200 } }), 200);
  assert.equal(pruneReclaimedBytes({ SpaceReclaimed: 100 }), 100);
  assert.equal(pruneReclaimedBytes({ Report: {} }), 0);
  assert.equal(pruneReclaimedBytes(null), 0);
  assert.equal(pruneReclaimedBytes({ SpaceReclaimed: 'x' }), 0);
});

test('safeRedirectTarget only allows in-app paths', () => {
  assert.equal(safeRedirectTarget('/stacks?x=1'), '/stacks?x=1');
  assert.equal(safeRedirectTarget(['/logs']), '/logs');
  assert.equal(safeRedirectTarget(undefined), '/dashboard');
  assert.equal(safeRedirectTarget('https://evil.example'), '/dashboard');
  assert.equal(safeRedirectTarget('//evil.example'), '/dashboard');
  assert.equal(safeRedirectTarget('/\\evil.example'), '/dashboard');
  assert.equal(safeRedirectTarget('/login?redirect=/x'), '/dashboard');
  assert.equal(safeRedirectTarget('javascript:alert(1)'), '/dashboard');
});

test('formatForecastLabel understands the capacity forecast API shape', () => {
  assert.equal(formatForecastLabel({ status: 'insufficient_data', message: 'Need more samples' }), 'Need more samples');
  assert.equal(formatForecastLabel({ status: 'ok', days_until_full: null, message: 'Disk usage is stable' }), 'Disk usage flat or shrinking');
  assert.match(formatForecastLabel({ status: 'critical', days_until_full: 0 }), /disk is full/);
  assert.match(formatForecastLabel({ status: 'warning', days_until_full: 12.4 }), /~12d/);
  assert.equal(formatMemoryMBValue(0), '—');
  assert.equal(formatMemoryMBValue(512), '512 MB');
  assert.equal(formatMemoryMBValue(2048), '2.00 GB');
});
