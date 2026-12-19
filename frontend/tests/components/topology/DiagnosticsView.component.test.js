import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import DiagnosticsView from '../../../src/features/topology/DiagnosticsView.vue';
import { harness, signIn, ADMIN, VIEWER, bodyText, q, qa, buttonByText, click, setValue, gate, flush } from '../_shared/_helpers.js';

const h = harness();
afterEach(() => h.done());

const NET = '/api/diagnostics/network';
const BROWSE = '/api/admin/volumes/browse';
const mountDiag = () => h.mount(DiagnosticsView);
const forms = () => qa('form');
const submit = async (form) => {
  form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flush();
};
const host = () => q('[aria-label="Target host"]');
const mode = () => q('[aria-label="Probe mode"]');
const port = () => q('[aria-label="Port"]');

test('defaults: DNS probe against 1.1.1.1 and no port field', () => {
  signIn(ADMIN);
  mountDiag();
  assert.equal(host().value, '1.1.1.1');
  assert.equal(mode().value, 'dns');
  assert.equal(port(), null);
});

test('probe host validation (negative): empty, spaces, illegal characters', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  mountDiag();
  for (const bad of ['', '   ', 'bad host', '-leading', 'ex@mple.com', 'a'.repeat(260)]) {
    await setValue(host(), bad);
    await submit(forms()[0]);
    assert.match(q('form [role="alert"]').textContent, /Enter a valid host name or IP address\./, JSON.stringify(bad));
  }
  assert.equal(api.calls.length, 0);
});

test('TCP probe requires a port from 1 to 65535', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  mountDiag();
  await setValue(mode(), 'tcp');
  assert.ok(port());
  for (const bad of ['', '0', '65536', '-1']) {
    await setValue(port(), bad);
    await submit(forms()[0]);
    assert.match(q('form [role="alert"]').textContent, /Enter a port from 1 to 65535\./, bad);
  }
  assert.equal(api.calls.length, 0);
});

test('DNS probe posts target, mode and port 0 and shows the resolved addresses', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`POST ${NET}`]: { body: { ok: true, mode: 'dns', target_host: 'example.com', latency_ms: 12, addresses: ['93.184.216.34', '2606:2800::1'] } } });
  mountDiag();
  await setValue(host(), '  example.com ');
  await submit(forms()[0]);
  assert.deepEqual(api.calls[0].json, { target_host: 'example.com', mode: 'dns', port: 0 });
  assert.match(api.calls[0].headers.authorization, /^Bearer /);
  assert.match(q('[role="status"]').textContent.replace(/\s+/g, ' '), /Resolved example\.com in 12 ms: 93\.184\.216\.34, 2606:2800::1/);
  assert.ok(q('.lh-alert-ok'));
});

test('TCP probe posts the port and shows the connection result', async () => {
  signIn(ADMIN);
  const api = h.mockApi({ [`POST ${NET}`]: { body: { ok: true, mode: 'tcp', target_host: 'db.local', port: 5432, latency_ms: 3 } } });
  mountDiag();
  await setValue(host(), 'db.local');
  await setValue(mode(), 'tcp');
  await setValue(port(), '5432');
  await submit(forms()[0]);
  assert.deepEqual(api.calls[0].json, { target_host: 'db.local', mode: 'tcp', port: 5432 });
  assert.match(q('[role="status"]').textContent.replace(/\s+/g, ' '), /Connected to db\.local:5432 in 3 ms/);
});

test('a failed probe (200 with ok=false) is shown as an error result with latency', async () => {
  signIn(ADMIN);
  h.mockApi({ [`POST ${NET}`]: { body: { ok: false, error: 'connection refused', latency_ms: 40 } } });
  mountDiag();
  await submit(forms()[0]);
  assert.ok(q('.lh-alert-err[role="status"]'));
  assert.match(q('[role="status"]').textContent.replace(/\s+/g, ' '), /connection refused \(40 ms\)/);
});

test('probe request failures (400, 403, 429, offline) show an alert and clear the old result', async () => {
  signIn(ADMIN);
  let res = { body: { ok: true, mode: 'dns', target_host: 'x', latency_ms: 1 } };
  const api = h.mockApi({ [`POST ${NET}`]: () => res });
  mountDiag();
  await submit(forms()[0]);
  assert.ok(q('[role="status"]'));
  res = { status: 400, body: { error: 'private addresses are not allowed' } };
  await submit(forms()[0]);
  assert.match(q('form [role="alert"]').textContent, /private addresses are not allowed/);
  assert.equal(q('[role="status"]'), null);
  res = { status: 403, body: { error: 'Forbidden' } };
  await submit(forms()[0]);
  assert.match(q('form [role="alert"]').textContent, /Forbidden/);
  res = { status: 429, body: { error: 'Too many probes' } };
  await submit(forms()[0]);
  assert.match(q('form [role="alert"]').textContent, /Too many probes/);
  res = { networkError: true };
  await submit(forms()[0]);
  assert.match(q('form [role="alert"]').textContent, /unreachable/);
  assert.equal(api.calls.length, 5);
});

test('probing is single-flight: the inputs lock and a second submit sends nothing', async () => {
  signIn(ADMIN);
  const g = gate();
  const api = h.mockApi({ [`POST ${NET}`]: async () => { await g.wait(); return { body: { ok: true, mode: 'dns', target_host: 'x', latency_ms: 1 } }; } });
  mountDiag();
  await submit(forms()[0]);
  assert.equal(buttonByText('Probing…').disabled, true);
  assert.equal(host().disabled, true);
  assert.equal(mode().disabled, true);
  await submit(forms()[0]);
  await click(buttonByText('Probing…'));
  await g.open();
  assert.equal(api.calls.length, 1);
});

test('the volume explorer is admin-only', () => {
  signIn(VIEWER);
  mountDiag();
  assert.equal(forms().length, 1);
  assert.doesNotMatch(bodyText(), /Volume Explorer/);
});

test('volume explorer validation (negative): names must be valid', async () => {
  signIn(ADMIN);
  const api = h.mockApi({});
  mountDiag();
  const name = () => q('[aria-label="Volume name"]');
  for (const bad of ['', 'bad name', '../etc', '-x', 'a'.repeat(129)]) {
    await setValue(name(), bad);
    await submit(forms()[1]);
    assert.match(forms()[1].querySelector('[role="alert"]').textContent, /Enter a valid volume name\./, JSON.stringify(bad));
  }
  assert.equal(api.calls.length, 0);
});

test('listing sends volume and path (default "/"), shows the output or "(empty)"', async () => {
  signIn(ADMIN);
  let output = 'drwxr-xr-x data\n-rw-r--r-- db.sqlite';
  const api = h.mockApi({ [`GET ${BROWSE}`]: () => ({ body: { output } }) });
  mountDiag();
  await setValue(q('[aria-label="Volume name"]'), '  app_data ');
  await submit(forms()[1]);
  assert.deepEqual(api.calls[0].query, { volume: 'app_data', path: '/' });
  assert.match(q('pre').textContent, /db\.sqlite/);
  await setValue(q('[aria-label="Directory path"]'), ' /data/sub ');
  output = '';
  await submit(forms()[1]);
  assert.deepEqual(api.calls[1].query, { volume: 'app_data', path: '/data/sub' });
  assert.equal(q('pre').textContent, '(empty)');
  await setValue(q('[aria-label="Directory path"]'), '   ');
  await submit(forms()[1]);
  assert.equal(api.calls[2].query.path, '/');
});

test('listing errors (404, 403, offline) are shown and clear the previous output; single-flight', async () => {
  signIn(ADMIN);
  const g = gate();
  let mode = 'ok';
  const api = h.mockApi({
    [`GET ${BROWSE}`]: async () => {
      if (mode === 'slow') { await g.wait(); return { body: { output: 'late' } }; }
      return mode === 'ok' ? { body: { output: 'listing' } } : mode === 'net' ? { networkError: true } : { status: mode, body: { error: mode === 404 ? 'volume not found' : 'Administrator access required' } };
    },
  });
  mountDiag();
  await setValue(q('[aria-label="Volume name"]'), 'vol1');
  await submit(forms()[1]);
  assert.ok(q('pre'));
  mode = 404;
  await submit(forms()[1]);
  assert.equal(q('pre'), null);
  assert.match(forms()[1].querySelector('[role="alert"]').textContent, /volume not found/);
  mode = 403;
  await submit(forms()[1]);
  assert.match(forms()[1].querySelector('[role="alert"]').textContent, /Administrator access required/);
  mode = 'net';
  await submit(forms()[1]);
  assert.match(forms()[1].querySelector('[role="alert"]').textContent, /unreachable/);
  mode = 'slow';
  await submit(forms()[1]);
  assert.equal(buttonByText('Listing…').disabled, true);
  await submit(forms()[1]);
  await g.open();
  assert.equal(api.calls.length, 5);
  assert.match(q('pre').textContent, /late/);
});

test('unmounting while a probe is in flight is harmless', async () => {
  signIn(ADMIN);
  const g = gate();
  h.mockApi({ [`POST ${NET}`]: async () => { await g.wait(); return { body: { ok: true, mode: 'dns', target_host: 'x', latency_ms: 1 } }; } });
  const w = mountDiag();
  await submit(forms()[0]);
  w.unmount();
  await g.open();
});
