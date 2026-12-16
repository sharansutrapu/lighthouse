import test from 'node:test';
import assert from 'node:assert/strict';
import { createEditorApi, applyBody } from '../src/features/container-editor/editorApi.js';

const recorder = () => {
  const calls = [];
  const call = async (path, init = {}) => {
    calls.push({ path, method: init.method || 'GET', body: init.body, signal: init.signal });
    return { ok: true, status: 200, data: {}, error: '' };
  };
  return { calls, api: createEditorApi(call) };
};

test('requests go to the documented endpoints with the documented bodies', async () => {
  const { calls, api } = recorder();
  const spec = { image: 'nginx' };
  await api.getSpec('abc123');
  await api.planSpec('abc123', spec, { keepOld: true });
  await api.applySpec('abc123', spec, { note: 'bump', keepOld: true, healthTimeout: 90 });
  await api.history('abc123');
  await api.revert('abc123', '7', { note: 'back' });
  await api.previewRevert('abc123', 7);
  await api.duplicate('abc123', 'web-copy', { spec, start: true });
  await api.duplicate('abc123', 'web-copy2');
  await api.rename('abc123', 'web-new');
  await api.compose('abc123');
  await api.parseRun('docker run nginx');

  assert.deepEqual(calls.map((c) => `${c.method} ${c.path}`), [
    'GET /api/containers/abc123/spec',
    'POST /api/containers/abc123/spec/plan',
    'POST /api/containers/abc123/spec/apply',
    'GET /api/containers/abc123/spec/history',
    'POST /api/containers/abc123/spec/revert',
    'POST /api/containers/abc123/spec/revert',
    'POST /api/containers/abc123/duplicate',
    'POST /api/containers/abc123/duplicate',
    'POST /api/containers/abc123/rename',
    'GET /api/containers/abc123/compose',
    'POST /api/containers/parse-run',
  ]);
  assert.deepEqual(calls[1].body, { spec, keep_old: true });
  assert.deepEqual(calls[2].body, { spec, note: 'bump', keep_old: true, health_timeout: 90 });
  assert.deepEqual(calls[4].body, { revision_id: 7, note: 'back' }, 'the revision id is sent as a number');
  assert.deepEqual(calls[5].body, { revision_id: 7, dry_run: true });
  assert.deepEqual(calls[6].body, { name: 'web-copy', spec, start: true });
  assert.deepEqual(calls[7].body, { name: 'web-copy2' }, 'no spec and no start flag unless asked');
  assert.deepEqual(calls[8].body, { name: 'web-new' });
  assert.deepEqual(calls[10].body, { command: 'docker run nginx' });
});

test('a container reference is always URL-encoded', async () => {
  const { calls, api } = recorder();
  await api.getSpec('../admin?x=1#');
  await api.rename('a/b', 'ok-name');
  assert.equal(calls[0].path, '/api/containers/..%2Fadmin%3Fx%3D1%23/spec');
  assert.equal(calls[1].path, '/api/containers/a%2Fb/rename');
});

test('only the options that were set are sent', () => {
  assert.deepEqual(applyBody(), {});
  assert.deepEqual(applyBody({}), {});
  assert.deepEqual(applyBody({ note: '', keepOld: false, mode: 'auto', acceptAnonymousLoss: false, force: false }), {});
  assert.deepEqual(
    applyBody({ note: 'n', keepOld: true, mode: 'recreate', acceptAnonymousLoss: true, healthTimeout: 120, stopTimeout: 0, force: true }),
    { note: 'n', keep_old: true, mode: 'recreate', accept_anonymous_volume_loss: true, health_timeout: 120, stop_timeout: 0, force: true },
  );
  assert.deepEqual(applyBody({ healthTimeout: 'ten', stopTimeout: -5 }), {}, 'junk numbers are dropped, the server default applies');
});

test('the abort signal is passed through to plan requests', async () => {
  const { calls, api } = recorder();
  const controller = new AbortController();
  await api.planSpec('abc', {}, {}, controller.signal);
  assert.equal(calls[0].signal, controller.signal);
});
