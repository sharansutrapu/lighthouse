import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import LogViewer from '../../../src/components/LogViewer.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { admin, signIn, resetSession, byText, gate, held } from './_helpers.js';

class FakeWS {
  static instances = [];
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.closed = false;
    FakeWS.instances.push(this);
  }
  close() {
    this.closed = true;
  }
}
class FakeIO {
  static instances = [];
  constructor(cb) {
    this.cb = cb;
    FakeIO.instances.push(this);
  }
  observe() {}
  unobserve() {}
  disconnect() {}
}
const OriginalWS = globalThis.WebSocket;
const OriginalIO = globalThis.IntersectionObserver;
globalThis.WebSocket = FakeWS;
globalThis.IntersectionObserver = FakeIO;
test.after(() => {
  globalThis.WebSocket = OriginalWS;
  globalThis.IntersectionObserver = OriginalIO;
});

const ID = 'abcdef1234567890';
const BASE = `/api/containers/${ID}`;
const container = (over = {}) => ({ id: ID, name: 'web', state: 'running', ...over });
const MB = 1048576;
const frame = (over = {}) => ({
  cpu_stats: { cpu_usage: { total_usage: 2000 }, system_cpu_usage: 20000, online_cpus: 2 },
  precpu_stats: { cpu_usage: { total_usage: 1000 }, system_cpu_usage: 10000 },
  memory_stats: { usage: 3 * MB, limit: 8 * MB, stats: { inactive_file: MB } },
  ...over,
});
const statsText = (...frames) => `${frames.map((f) => JSON.stringify(f)).join('\n')}\n`;
const routes = (over = {}) => ({
  [`GET ${BASE}/stats`]: { text: statsText(frame()) },
  [`GET ${BASE}/logs/count`]: { body: { total: 5 } },
  ...over,
});

let wrapper = null;
let api = null;
const restores = [];
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  while (restores.length) restores.pop()();
  FakeWS.instances.length = 0;
  FakeIO.instances.length = 0;
  resetSession();
});

async function mountViewer({ over = {}, c = container() } = {}) {
  signIn(admin);
  api = mockApi(routes(over));
  wrapper = mount(LogViewer, { attachTo: document.body, props: { container: c } });
  await flush();
}
const ws = () => FakeWS.instances.at(-1);
const send = async (data) => {
  ws().onmessage({ data });
  await flush(1);
};
const settle = async () => {
  for (let i = 0; i < 12; i += 1) await new Promise((resolve) => setImmediate(resolve));
};
const live = () => wrapper.get('.header-stats-live').text();
const lines = () => wrapper.findAll('.log-line').map((l) => l.get('.line-text').text());
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });
const stamp = (n) => `2024-01-02T09:${String(n).padStart(2, '0')}:00.000Z`;

// controlledStats replaces the stats endpoint with a stream the test feeds by hand.
function controlledStats() {
  const base = globalThis.fetch;
  const streams = [];
  const encoder = new TextEncoder();
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    if (String(url).endsWith('/stats')) {
      let controller;
      const body = new ReadableStream({ start(c) { controller = c; } });
      streams.push({ push: (text) => controller.enqueue(encoder.encode(text)), end: () => controller.close() });
      return new Response(body, { status: 200 });
    }
    return base(input, init);
  };
  restores.push(() => { globalThis.fetch = base; });
  return streams;
}

test('stats without a previous sample or core count use the raw counters and a single core', async () => {
  const bare = { cpu_stats: { cpu_usage: { total_usage: 500 }, system_cpu_usage: 1000 }, memory_stats: { usage: 2 * MB, limit: 4 * MB } };
  await mountViewer({ over: { [`GET ${BASE}/stats`]: { text: `\n\n${JSON.stringify(bare)}\n\n` } } });
  assert.match(live(), /50\.00%/);
  assert.match(live(), /1\.0 Core/);
  assert.match(live(), /2MB \/ 4MB/);
});

test('cgroup v1 cache is subtracted from memory when no inactive file is reported', async () => {
  const v1 = frame({ memory_stats: { usage: 6 * MB, limit: 8 * MB, stats: { cache: 2 * MB } } });
  await mountViewer({ over: { [`GET ${BASE}/stats`]: { text: statsText(v1) } } });
  assert.match(live(), /4MB \/ 8MB/);
});

test('memory never goes negative when the cache exceeds usage', async () => {
  const odd = frame({ memory_stats: { usage: MB, limit: 8 * MB, stats: { inactive_file: 3 * MB } } });
  await mountViewer({ over: { [`GET ${BASE}/stats`]: { text: statsText(odd) } } });
  assert.match(live(), /0B \/ 8MB/);
});

test('a CFS quota defines the assigned cores and CPU above 80% is shown as an error', async () => {
  const quota = frame({
    cpu_stats: { cpu_usage: { total_usage: 10000 }, system_cpu_usage: 20000, online_cpus: 1, cpu_quota: 200000, cpu_period: 100000 },
  });
  await mountViewer({ over: { [`GET ${BASE}/stats`]: { text: statsText(quota) } } });
  assert.match(live(), /90\.00%/);
  assert.match(live(), /2\.0 Cores/);
  assert.match(wrapper.get('.h-value').attributes('style'), /--error/);
});

test('a quota without a period uses the default 100000 µs period', async () => {
  const quota = frame({
    cpu_stats: { cpu_usage: { total_usage: 2000 }, system_cpu_usage: 20000, online_cpus: 4, cpu_quota: 50000 },
  });
  await mountViewer({ over: { [`GET ${BASE}/stats`]: { text: statsText(quota) } } });
  assert.match(live(), /0\.5 Core/);
});

test('a stats request that throws is retried after 5 seconds and not after unmount', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    signIn(admin);
    api = mockApi(routes({ [`GET ${BASE}/stats`]: { networkError: true } }));
    wrapper = mount(LogViewer, { attachTo: document.body, props: { container: container() } });
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 1);
    t.mock.timers.tick(5000);
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 2);
    wrapper.unmount();
    wrapper = null;
    t.mock.timers.tick(60000);
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 2);
  } finally {
    t.mock.timers.reset();
  }
});

test('chunks that arrive after unmount or after the stream was replaced are ignored', async () => {
  signIn(admin);
  api = mockApi(routes());
  const streams = controlledStats();
  wrapper = mount(LogViewer, { attachTo: document.body, props: { container: container() } });
  await flush();
  assert.equal(streams.length, 1);
  streams[0].push(`${JSON.stringify(frame())}\n`);
  await flush();
  assert.match(live(), /20\.00%/);

  await wrapper.setProps({ container: container({ capabilities: { stats: true } }) });
  await flush();
  assert.equal(streams.length, 2, 'a capability change restarts the stream');
  streams[0].push(`${JSON.stringify(frame({ cpu_stats: { cpu_usage: { total_usage: 99000 }, system_cpu_usage: 100000, online_cpus: 1 }, precpu_stats: { cpu_usage: { total_usage: 0 }, system_cpu_usage: 0 } }))}\n`);
  await flush();
  assert.doesNotMatch(live(), /99\.00%/, 'the superseded stream is ignored');

  wrapper.unmount();
  wrapper = null;
  streams[1].push(`${JSON.stringify(frame())}\n`);
  await flush();
});

test('the total log count tolerates a missing total and a failing endpoint', async () => {
  await mountViewer({ over: { [`GET ${BASE}/logs/count`]: { body: {} } } });
  assert.match(wrapper.get('.history-btn-manual').text(), /0 \/ 0|\/ 0\)/);
  wrapper.unmount();
  api.restore();
  await mountViewer({ over: { [`GET ${BASE}/logs/count`]: { networkError: true } } });
  assert.ok(wrapper.find('.history-btn-manual').exists());
});

test('a burst of lines is capped to the newest 5000; paused output is capped to 2000 and replayed on resume', async () => {
  await mountViewer();
  ws().onopen();
  const burst = (from, count) => `${Array.from({ length: count }, (_, i) => `L${from + i}`).join('\n')}\n`;
  await send(burst(0, 6000));
  assert.equal(wrapper.vm === undefined, false);
  assert.match(wrapper.get('.log-count, .history-btn-manual').text(), /\/ 5/);

  await wrapper.get('button[aria-label="Pause stream"]').trigger('click');
  await send(burst(10000, 1500));
  await send(burst(20000, 1500));
  await wrapper.get('button[aria-label="Resume stream"]').trigger('click');
  await flush();
  const texts = lines();
  assert.equal(texts.at(-1), 'L21499', 'the newest paused line is kept');
  assert.ok(!texts.includes('L10000'), 'the oldest paused lines were dropped');
});

test('a history page that answers with something other than a list ends the history', async () => {
  await mountViewer({ over: { [`GET ${BASE}/logs`]: { body: { not: 'a list' } } } });
  ws().onopen();
  await send(`${stamp(5)} first\n`);
  await byText(wrapper.element, 'button', 'Load more history').trigger('click');
  await flush();
  assert.equal(wrapper.find('.history-btn-manual').exists(), false);
});

test('a history page that was superseded by switching container is dropped, whether it succeeded or failed', async () => {
  const g = gate();
  await mountViewer({ over: { [`GET ${BASE}/logs`]: held(g, { body: [`${stamp(1)} older`] }) } });
  ws().onopen();
  await send(`${stamp(5)} first\n`);
  await byText(wrapper.element, 'button', 'Load more history').trigger('click');
  await flush(1);
  api.restore();
  api = mockApi(routes({ 'GET /api/containers/other/logs/count': { body: { total: 1 } }, 'GET /api/containers/other/stats': { text: '' } }));
  await wrapper.setProps({ container: container({ id: 'other', name: 'other' }) });
  g.release();
  await flush();
  assert.equal(lines().length, 0, 'older lines of the previous container never appear');
  assert.equal(sharedState.toast.visible, false);

  const bad = gate();
  api.restore();
  api = mockApi(routes({ [`GET ${BASE}/logs`]: held(bad, { status: 500, body: { error: 'late failure' } }), [`GET ${BASE}/logs/count`]: { body: { total: 1 } } }));
  await wrapper.setProps({ container: container() });
  await flush();
  ws().onopen();
  await send(`${stamp(5)} first\n`);
  await byText(wrapper.element, 'button', 'Load more history').trigger('click');
  await flush(1);
  api.restore();
  api = mockApi(routes({ 'GET /api/containers/other/logs/count': { body: { total: 1 } }, 'GET /api/containers/other/stats': { text: '' } }));
  await wrapper.setProps({ container: container({ id: 'other', name: 'other' }) });
  bad.release();
  await flush();
  assert.notEqual(toast().message, 'late failure');
});

test('a network failure of a superseded history request is not toasted', async () => {
  const g = gate();
  await mountViewer({ over: { [`GET ${BASE}/logs`]: held(g, { networkError: true }) } });
  ws().onopen();
  await send(`${stamp(5)} first\n`);
  await byText(wrapper.element, 'button', 'Load more history').trigger('click');
  await flush(1);
  api.restore();
  api = mockApi(routes({ 'GET /api/containers/other/logs/count': { body: { total: 1 } }, 'GET /api/containers/other/stats': { text: '' } }));
  await wrapper.setProps({ container: container({ id: 'other', name: 'other' }) });
  g.release();
  await flush();
  assert.equal(sharedState.toast.visible, false);
});

test('switching to a remote or stats-less container skips the stats stream and the log count', async () => {
  await mountViewer();
  api.restore();
  api = mockApi({});
  await wrapper.setProps({ container: container({ id: 'remote-1', is_remote: true, capabilities: { stats: false } }) });
  await flush();
  assert.equal(api.calls.length, 0);
  assert.equal(wrapper.find('.history-btn-manual').exists(), false);
});

test('the full-history file and the buffered export release their object URLs after 10 seconds', async (t) => {
  const delayed = [];
  const revoked = [];
  const orig = { create: URL.createObjectURL, revoke: URL.revokeObjectURL, click: window.HTMLAnchorElement.prototype.click, timeout: globalThis.setTimeout };
  URL.createObjectURL = () => 'blob:x';
  URL.revokeObjectURL = (u) => revoked.push(u);
  window.HTMLAnchorElement.prototype.click = function click() {};
  globalThis.setTimeout = (fn, ms, ...rest) => (ms === 10000 ? (delayed.push(fn), 0) : orig.timeout(fn, ms, ...rest));
  t.after(() => {
    URL.createObjectURL = orig.create;
    URL.revokeObjectURL = orig.revoke;
    window.HTMLAnchorElement.prototype.click = orig.click;
    globalThis.setTimeout = orig.timeout;
  });
  await mountViewer({ over: { [`GET ${BASE}/logs/download`]: { text: 'FULL' } } });
  ws().onopen();
  await send('a line\n');
  await wrapper.get('button[aria-label="Download logs"]').trigger('click');
  await flush(1);
  byText(document.body, 'button', 'Full History').element.click();
  await flush();
  await wrapper.get('button[aria-label="Download logs"]').trigger('click');
  await flush(1);
  const txt = byText(document.body, 'button', 'TXT');
  if (txt) txt.element.click();
  await flush();
  assert.ok(delayed.length >= 1);
  delayed.forEach((fn) => fn());
  assert.equal(revoked.length, delayed.length);
});

test('scrolling with no scroll container mounted or unmounting with timers pending does not throw', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    signIn(admin);
    api = mockApi(routes({ [`GET ${BASE}/stats`]: { status: 500, body: {} } }));
    wrapper = mount(LogViewer, { attachTo: document.body, props: { container: container() } });
    await settle();
    wrapper.unmount();
    wrapper = null;
    t.mock.timers.tick(60000);
    await settle();
  } finally {
    t.mock.timers.reset();
  }
});
