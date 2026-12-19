import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import MetricsCapacityView from '../../../src/views/MetricsCapacityView.vue';
import MetricsChecksView from '../../../src/views/MetricsChecksView.vue';
import MetricsTimelineView from '../../../src/views/MetricsTimelineView.vue';
import { resetSession, signIn, text, gate, ADMIN } from './_helpers.js';
import { holdNextJson } from './_helpers2.js';

let api;
let wrapper;
const restores = [];

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
});
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  while (restores.length) restores.pop()();
  resetDom();
  resetSession();
});

const open = async (component) => {
  wrapper = mount(component, { attachTo: document.body });
  await flush();
};
const refreshButton = () => wrapper.findAll('button').find((b) => /Refresh/.test(b.text()));
// forceRefresh clicks Refresh even while a load is running, to simulate overlapping loads.
const forceRefresh = async () => {
  const button = refreshButton().element;
  button.disabled = false;
  button.click();
  await flush();
};

test('Capacity: rows without status, limit or recommendation show the defaults', async () => {
  api = mockApi({
    'GET /api/capacity/containers': { body: [{ name: 'bare', container_id: 'c1' }, { name: 'sized', status: 'oversized', mem_limit_bytes: 536870912, suggested_mem_mb: 256, recommendation: 'Lower it' }] },
    'GET /api/capacity/forecast': { body: { forecast: null } },
  });
  await open(MetricsCapacityView);
  const rows = wrapper.findAll('tbody tr');
  assert.match(rows[0].text(), /bare\s*optimal\s*Unbounded/);
  assert.match(rows[1].text(), /sized\s*oversized\s*512\s*MB/i);
  assert.match(rows[1].text(), /Lower it/);
});

test('Capacity: a forecast failure other than 403 shows the server message or the generic one', async () => {
  api = mockApi({
    'GET /api/capacity/containers': { body: [{ name: 'web' }] },
    'GET /api/capacity/forecast': { status: 503, body: { error: 'forecast engine warming up' } },
  });
  await open(MetricsCapacityView);
  assert.match(text(wrapper), /forecast engine warming up/);
  assert.match(text(wrapper), /web/, 'the container advice still renders');
  wrapper.unmount();
  api.restore();

  api = mockApi({
    'GET /api/capacity/containers': { body: [] },
    'GET /api/capacity/forecast': { status: 502, text: 'bad gateway' },
  });
  await open(MetricsCapacityView);
  assert.match(text(wrapper), /Disk forecast is unavailable\./);
});

test('Capacity: an object answer without containers is treated as empty', async () => {
  api = mockApi({
    'GET /api/capacity/containers': { body: { unexpected: true } },
    'GET /api/capacity/forecast': { body: {} },
  });
  await open(MetricsCapacityView);
  assert.match(text(wrapper), /No container sizing recommendations yet/);
});

test('Capacity: a failure without any message falls back to a generic error', async () => {
  api = mockApi({ 'GET /api/capacity/containers': { body: [] }, 'GET /api/capacity/forecast': { body: {} } });
  const base = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    if (String(input?.url ?? input).includes('/api/capacity/containers')) throw new Error('');
    return base(input, init);
  };
  restores.push(() => { globalThis.fetch = base; });
  await open(MetricsCapacityView);
  assert.equal(wrapper.get('[role="alert"]').text(), 'Failed to load capacity advisor');
});

test('Capacity: a failure of an outdated load is not shown, and an outdated body is dropped', async () => {
  const slow = gate();
  let call = 0;
  api = mockApi({
    'GET /api/capacity/containers': () => {
      call += 1;
      return call === 1 ? slow.hold({ status: 500, body: { error: 'old failure' } }) : { body: [{ name: 'fresh' }] };
    },
    'GET /api/capacity/forecast': { body: {} },
  });
  wrapper = mount(MetricsCapacityView, { attachTo: document.body });
  await flush(1);
  await forceRefresh();
  slow.release();
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
  assert.match(text(wrapper), /fresh/);
});

test('Capacity: a body still being parsed when a newer load completes is discarded', async () => {
  let call = 0;
  api = mockApi({
    'GET /api/capacity/containers': () => {
      call += 1;
      return { body: [{ name: call === 1 ? 'parsed-late' : 'fresh' }] };
    },
    'GET /api/capacity/forecast': { body: {} },
  });
  const held = holdNextJson();
  restores.push(held.restore);
  wrapper = mount(MetricsCapacityView, { attachTo: document.body });
  await flush(2);
  await forceRefresh();
  held.release();
  await flush();
  assert.match(text(wrapper), /fresh/);
  assert.doesNotMatch(text(wrapper), /parsed-late/);
});

test('Checks: an object without a checks list is empty, and missing fields use defaults', async () => {
  api = mockApi({ 'GET /api/checks': { body: { unexpected: true } } });
  await open(MetricsChecksView);
  assert.match(text(wrapper), /No uptime checks configured yet/);
  wrapper.unmount();
  api.restore();

  api = mockApi({ 'GET /api/checks': { body: { checks: [{ id: 9, name: 'bare' }] } } });
  await open(MetricsChecksView);
  assert.match(text(wrapper), /bare/);
  assert.match(text(wrapper), /Status: unknown/);
});

test('Checks: a failure without a message falls back, and outdated results or failures are ignored', async () => {
  api = mockApi({ 'GET /api/checks': { body: [] } });
  const base = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error(''); };
  restores.push(() => { globalThis.fetch = base; });
  await open(MetricsChecksView);
  assert.equal(wrapper.get('[role="alert"]').text(), 'Failed to load checks');
  wrapper.unmount();
  wrapper = null;
  globalThis.fetch = base;
  api.restore();

  const slow = gate();
  let call = 0;
  api = mockApi({
    'GET /api/checks': () => {
      call += 1;
      return call === 1 ? slow.hold({ status: 500, body: { error: 'old failure' } }) : { body: [{ id: 1, name: 'fresh', kind: 'tcp', target: 'h:1' }] };
    },
  });
  wrapper = mount(MetricsChecksView, { attachTo: document.body });
  await flush(1);
  await forceRefresh();
  slow.release();
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
  assert.match(text(wrapper), /fresh/);
});

test('Checks: a body still being parsed when a newer load completes is discarded', async () => {
  let call = 0;
  api = mockApi({
    'GET /api/checks': () => {
      call += 1;
      return { body: [{ id: call, name: call === 1 ? 'parsed-late' : 'fresh', kind: 'tcp', target: 'h:1' }] };
    },
  });
  const held = holdNextJson();
  restores.push(held.restore);
  wrapper = mount(MetricsChecksView, { attachTo: document.body });
  await flush(2);
  await forceRefresh();
  held.release();
  await flush();
  assert.match(text(wrapper), /fresh/);
  assert.doesNotMatch(text(wrapper), /parsed-late/);
});

test('Timeline: an object with an events list is accepted; rows without id, kind, severity or subject use defaults', async () => {
  api = mockApi({ 'GET /api/timeline': { body: { events: [{ time: '2026-01-02T03:04:05Z', title: 'bare event' }, { id: 3, title: 'no time', kind: 'deploy', severity: 'warn', subject: 'web', node_id: 'edge-1' }] } } });
  await open(MetricsTimelineView);
  const rows = wrapper.findAll('.timeline-row');
  assert.equal(rows.length, 2);
  assert.match(rows[0].text(), /EVENT/);
  assert.match(rows[0].text(), /system/);
  assert.ok(rows[0].find('.sev-info').exists());
  assert.match(rows[1].text(), /DEPLOY.*web.*edge-1.*\u2014/);
  assert.ok(rows[1].find('.sev-warn').exists());
});

test('Timeline: an object without events is empty and a failure without a message falls back', async () => {
  api = mockApi({ 'GET /api/timeline': { body: { unexpected: true } } });
  await open(MetricsTimelineView);
  assert.match(text(wrapper), /No timeline events found/);
  wrapper.unmount();
  api.restore();

  api = mockApi({});
  const base = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error(''); };
  restores.push(() => { globalThis.fetch = base; });
  await open(MetricsTimelineView);
  assert.equal(wrapper.get('[role="alert"]').text(), 'Failed to load timeline');
});

test('Timeline: a failure or body of an outdated load is ignored', async () => {
  const slow = gate();
  let call = 0;
  api = mockApi({
    'GET /api/timeline': () => {
      call += 1;
      return call === 1 ? slow.hold({ status: 500, body: { error: 'old failure' } }) : { body: [{ id: 2, title: 'fresh-event' }] };
    },
  });
  wrapper = mount(MetricsTimelineView, { attachTo: document.body });
  await flush(1);
  await forceRefresh();
  slow.release();
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
  assert.match(text(wrapper), /fresh-event/);
  wrapper.unmount();
  wrapper = null;
  api.restore();

  call = 0;
  api = mockApi({ 'GET /api/timeline': () => ({ body: [{ id: call += 1, title: call === 1 ? 'parsed-late' : 'fresh-event' }] }) });
  const held = holdNextJson();
  restores.push(held.restore);
  wrapper = mount(MetricsTimelineView, { attachTo: document.body });
  await flush(2);
  await forceRefresh();
  held.release();
  await flush();
  assert.match(text(wrapper), /fresh-event/);
  assert.doesNotMatch(text(wrapper), /parsed-late/);
});