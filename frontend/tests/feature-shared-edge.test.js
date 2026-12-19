import './helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { api } from '../src/features/_shared/api.js';
import { severityClass, plural, formatDuration } from '../src/features/_shared/format.js';
import { sortDoctorChecks } from '../src/features/onboarding/onboardingHelpers.js';

test('severityClass maps every level to a badge class', () => {
  for (const level of ['block', 'blocked', 'critical', 'high', 'failed', 'denied', 'error']) assert.equal(severityClass(level), 'badge-error', level);
  for (const level of ['warn', 'warning', 'medium']) assert.equal(severityClass(level), 'badge-warning', level);
  for (const level of ['ok', 'success', 'succeeded', 'low']) assert.equal(severityClass(level), 'badge-success', level);
  for (const level of ['info', '', undefined]) assert.equal(severityClass(level), 'badge-dim', String(level));
});

test('plural and formatDuration', () => {
  assert.equal(plural(1, 'item'), '1 item');
  assert.equal(plural(2, 'item'), '2 items');
  assert.equal(plural(0, 'person', 'people'), '0 people');
  assert.equal(formatDuration(-1), '');
  assert.equal(formatDuration(NaN), '');
  assert.equal(formatDuration(850), '850 ms');
  assert.equal(formatDuration(4200), '4.2 s');
  assert.equal(formatDuration(185000), '3m 05s');
});

test('api() resolves as cancelled when the caller aborted before sending', async () => {
  const original = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, init) => {
    seen.push(init.signal.aborted);
    if (init.signal.aborted) throw new DOMException('aborted', 'AbortError');
    return new Response('{}');
  };
  try {
    const already = new AbortController();
    already.abort();
    assert.deepEqual(await api('/api/slow', { signal: already.signal }), { ok: false, status: 0, data: null, error: 'Cancelled' });
    assert.deepEqual(seen, [true], 'the request is sent under an already aborted signal');
    assert.equal((await api('/api/slow')).ok, true);
  } finally {
    globalThis.fetch = original;
  }
});

test('api() reports a cancelled request when fetch fails with AbortError', async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new DOMException('aborted', 'AbortError');
  };
  try {
    assert.deepEqual(await api('/api/x'), { ok: false, status: 0, data: null, error: 'Cancelled' });
  } finally {
    globalThis.fetch = original;
  }
});

test('api() times out a request that gets no answer and can be given no timeout', async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (url, init) => new Promise((resolve, reject) => {
    init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
  });
  try {
    assert.deepEqual(await api('/api/hang', { timeoutMs: 10 }), { ok: false, status: 0, data: null, error: 'The request timed out.' });
  } finally {
    globalThis.fetch = original;
  }
});

test('sortDoctorChecks puts failures first, keeps order within a status and ranks unknown statuses with info', () => {
  const checks = [
    { id: 'p1', status: 'pass' },
    { id: 'x1', status: 'mystery' },
    { id: 'w1', status: 'warn' },
    { id: 'f1', status: 'fail' },
    { id: 'i1', status: 'info' },
    { id: 'f2', status: 'fail' },
    { id: 'x2' },
  ];
  assert.deepEqual(sortDoctorChecks(checks).map((c) => c.id), ['f1', 'f2', 'w1', 'x1', 'i1', 'x2', 'p1']);
  assert.deepEqual(sortDoctorChecks(), []);
});
