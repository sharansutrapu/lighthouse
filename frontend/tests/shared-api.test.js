import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { api } from '../src/features/_shared/api.js';

const originalStorage = globalThis.localStorage;

beforeEach(() => {
  const values = new Map();
  globalThis.localStorage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
    removeItem: (key) => values.delete(key),
  };
});

afterEach(() => {
  if (originalStorage === undefined) delete globalThis.localStorage;
  else globalThis.localStorage = originalStorage;
});

test('api returns parsed JSON and sends a JSON body', async (context) => {
  context.mock.method(globalThis, 'fetch', async (input, init) => {
    assert.equal(init.headers.get('Content-Type'), 'application/json');
    assert.equal(init.body, '{"a":1}');
    return Response.json({ ok: true });
  });
  const res = await api('/api/x', { method: 'POST', body: { a: 1 } });
  assert.deepEqual(res, { ok: true, status: 200, data: { ok: true }, error: '' });
});

test('api surfaces JSON error, framework message and plain-text error bodies', async (context) => {
  const bodies = [
    [Response.json({ error: 'Nope' }, { status: 400 }), 'Nope'],
    [Response.json({ message: 'Not Found' }, { status: 404 }), 'Not Found'],
    [new Response('upstream exploded\n', { status: 502 }), 'upstream exploded'],
    [new Response('<html>bad gateway</html>', { status: 502 }), 'Request failed (HTTP 502)'],
    [new Response('', { status: 500 }), 'Request failed (HTTP 500)'],
  ];
  let i = 0;
  context.mock.method(globalThis, 'fetch', async () => bodies[i++][0]);
  for (const [, expected] of bodies) {
    const res = await api('/api/x');
    assert.equal(res.ok, false);
    assert.equal(res.error, expected);
  }
});

test('api treats 204 as success without a body and network failures as unreachable', async (context) => {
  context.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 204 }));
  assert.deepEqual(await api('/api/x', { method: 'DELETE' }), { ok: true, status: 204, data: null, error: '' });
  context.mock.restoreAll();
  context.mock.method(globalThis, 'fetch', async () => { throw new TypeError('failed to fetch'); });
  const res = await api('/api/x');
  assert.equal(res.status, 0);
  assert.equal(res.error, 'The server is unreachable.');
});

test('api reports a caller abort as Cancelled and a stalled request as timed out', async (context) => {
  context.mock.method(globalThis, 'fetch', (input, init) => new Promise((resolve, reject) => {
    const abort = () => reject(new DOMException('aborted', 'AbortError'));
    if (init.signal.aborted) abort();
    else init.signal.addEventListener('abort', abort);
  }));
  const controller = new AbortController();
  const pending = api('/api/x', { signal: controller.signal });
  controller.abort();
  assert.equal((await pending).error, 'Cancelled');
  assert.equal((await api('/api/x', { timeoutMs: 10 })).error, 'The request timed out.');
});
