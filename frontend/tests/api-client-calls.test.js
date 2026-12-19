import './helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import * as client from '../src/api/client.js';
import { mockApi } from './helpers/mockApi.js';

const endpoints = {
  getConfig: '/api/config',
  getContainers: '/api/containers',
  getStacks: '/api/stacks',
  getCatalog: '/api/catalog',
  getTopology: '/api/topology',
  getDoctor: '/api/admin/doctor',
  getOpenAPI: '/api/openapi.json',
};

test('the client exports exactly the documented endpoint functions', () => {
  assert.deepEqual(Object.keys(client).sort(), Object.keys(endpoints).sort());
});

for (const [name, path] of Object.entries(endpoints)) {
  test(`${name}() sends GET ${path} and resolves to the parsed answer`, async () => {
    const api = mockApi({ [`GET ${path}`]: { body: { marker: name } } });
    try {
      const result = await client[name]();
      assert.deepEqual(result, { ok: true, status: 200, data: { marker: name }, error: '' });
      assert.deepEqual(api.calls.map((c) => `${c.method} ${c.path}`), [`GET ${path}`]);
      assert.equal(api.calls[0].headers['x-lighthouse-client'], 'web');
      assert.deepEqual(api.unmatched, []);
    } finally {
      api.restore();
    }
  });
}

test('options are passed through: extra headers are sent and failures resolve instead of throwing', async () => {
  const api = mockApi({ 'GET /api/stacks': { status: 503, body: { error: 'daemon down' } } });
  try {
    const result = await client.getStacks({ headers: { 'X-Trace': 'abc' } });
    assert.deepEqual(result, { ok: false, status: 503, data: { error: 'daemon down' }, error: 'daemon down' });
    assert.equal(api.calls[0].headers['x-trace'], 'abc');
  } finally {
    api.restore();
  }
});

test('an unreachable server resolves to a failed result', async () => {
  const api = mockApi({ 'GET /api/config': { networkError: true } });
  try {
    assert.deepEqual(await client.getConfig(), { ok: false, status: 0, data: null, error: 'The server is unreachable.' });
  } finally {
    api.restore();
  }
});
