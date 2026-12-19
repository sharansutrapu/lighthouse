import './helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h, nextTick, reactive } from 'vue';
import { mount } from '@vue/test-utils';
import { useCronPreview } from '../src/features/automation/useCronPreview.js';
import { mockApi, flush } from './helpers/mockApi.js';
import { resetDom } from './helpers/dom.js';

let api;
let wrapper;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  resetDom();
});

async function waitFor(check, label) {
  for (let i = 0; i < 500; i += 1) {
    if (check()) return;
    await flush(1);
  }
  throw new Error(`timed out waiting for ${label}`);
}

function setup(state, options = { delay: 0 }) {
  let result;
  wrapper = mount(defineComponent({
    setup() {
      result = useCronPreview(() => state.expr, () => state.zone, options);
      return () => h('div');
    },
  }));
  return result;
}
const previews = () => api.callsTo('GET', '/api/schedules/preview');

test('a valid expression is checked by the server and its description and next runs are shown', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { body: { description: 'At 03:00 every day', next: ['2026-06-04T03:00:00Z'] } } });
  const state = reactive({ expr: '0 3 * * *', zone: 'Europe/Berlin' });
  const { preview, cronCheck, description } = setup(state);
  assert.equal(preview.loading, true, 'loading from the start');
  assert.deepEqual(cronCheck.value, { ok: true, error: '' });
  assert.equal(description.value, 'At 03:00 every day', 'the local description is shown until the server answers');
  await waitFor(() => !preview.loading, 'the preview');
  assert.deepEqual(previews().map((c) => c.query), [{ cron: '0 3 * * *', tz: 'Europe/Berlin', count: '5' }]);
  assert.equal(preview.description, 'At 03:00 every day');
  assert.deepEqual([...preview.next], ['2026-06-04T03:00:00Z']);
  assert.equal(preview.error, '');
});

test('the count option is sent to the server', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { body: {} } });
  const { preview } = setup(reactive({ expr: '* * * * *', zone: 'UTC' }), { delay: 0, count: 3 });
  await waitFor(() => !preview.loading, 'the preview');
  assert.equal(previews()[0].query.count, '3');
});

test('a server answer without description or runs leaves both empty and the local description takes over', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { body: {} } });
  const { preview, description } = setup(reactive({ expr: '*/15 * * * *', zone: 'UTC' }));
  await waitFor(() => !preview.loading, 'the preview');
  assert.equal(preview.description, '');
  assert.deepEqual([...preview.next], []);
  assert.equal(description.value, 'Every 15 minutes');
});

test('a server error is reported and clears the runs', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { status: 400, body: { error: 'unknown time zone' } } });
  const { preview, description } = setup(reactive({ expr: '0 3 * * *', zone: 'Mars/Base' }));
  await waitFor(() => !preview.loading, 'the preview');
  assert.equal(preview.error, 'unknown time zone');
  assert.equal(preview.description, '');
  assert.deepEqual([...preview.next], []);
  assert.equal(description.value, 'At 03:00 every day');
});

test('missing expression or zone values are treated as empty and never requested', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { body: {} } });
  const state = reactive({ expr: undefined, zone: undefined });
  const { preview, cronCheck, description } = setup(state);
  assert.equal(preview.loading, false);
  assert.equal(cronCheck.value.ok, false);
  assert.equal(description.value, '');
  state.expr = null;
  state.zone = null;
  await flush(5);
  assert.equal(previews().length, 0);
  assert.equal(preview.loading, false);
});

test('an empty server answer (no body at all) leaves the preview empty', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { status: 204 } });
  const { preview } = setup(reactive({ expr: '0 3 * * *', zone: 'UTC' }));
  await waitFor(() => previews().length === 1 && !preview.loading, 'the preview');
  assert.equal(preview.error, '');
  assert.equal(preview.description, '');
  assert.deepEqual([...preview.next], []);
});

test('an invalid expression or an empty zone is never sent to the server', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { body: { description: 'x', next: ['t'] } } });
  const state = reactive({ expr: 'not cron', zone: 'UTC' });
  const { preview, cronCheck, description } = setup(state);
  assert.equal(preview.loading, false);
  assert.equal(cronCheck.value.ok, false);
  assert.equal(description.value, '');
  state.expr = '0 3 * * *';
  state.zone = '  ';
  await flush(10);
  assert.equal(preview.loading, false);
  assert.equal(previews().length, 0);
  state.zone = 'UTC';
  await waitFor(() => previews().length === 1 && !preview.loading, 'the request once both are valid');
  assert.equal(preview.description, 'x');
  state.expr = '';
  await waitFor(() => preview.description === '' && !preview.loading, 'the preview to clear');
  assert.deepEqual([...preview.next], []);
  assert.equal(previews().length, 1);
});

test('an answer for an older expression is ignored when a newer one was typed meanwhile', async () => {
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  api = mockApi({
    'GET /api/schedules/preview': async (req) => {
      if (req.query.cron === '0 3 * * *') {
        await held;
        return { body: { description: 'OLD', next: ['old'] } };
      }
      return { body: { description: 'NEW', next: ['new'] } };
    },
  });
  const state = reactive({ expr: '0 3 * * *', zone: 'UTC' });
  const { preview } = setup(state);
  await waitFor(() => previews().length === 1, 'the first request');
  state.expr = '0 4 * * *';
  await waitFor(() => preview.description === 'NEW', 'the newer answer');
  release();
  await flush(10);
  assert.equal(preview.description, 'NEW', 'the late old answer did not overwrite it');
  assert.deepEqual([...preview.next], ['new']);
});

test('typing drops what was shown at once and requests are debounced and cancelled on unmount', async () => {
  api = mockApi({ 'GET /api/schedules/preview': { body: { description: 'shown', next: ['n'] } } });
  const state = reactive({ expr: '0 3 * * *', zone: 'UTC' });
  const { preview } = setup(state, { delay: 0 });
  await waitFor(() => preview.description === 'shown', 'the first preview');
  state.expr = '0 4 * * *';
  await nextTick();
  assert.equal(preview.description, '', 'the old description is dropped immediately');
  assert.equal(preview.loading, true);
  await waitFor(() => preview.description === 'shown', 'the second preview');
  assert.equal(previews().length, 2);

  wrapper.unmount();
  wrapper = null;
  state.expr = '0 5 * * *';
  await flush(10);
  assert.equal(previews().length, 2, 'no more requests after unmount');
});
