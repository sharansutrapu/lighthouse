import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { nextTick } from 'vue';
import LogViewer from '../../../src/components/LogViewer.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { secureStorage } from '../../../src/utils/storage.js';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { admin, signIn, resetSession, byText, key, gate, held } from './_helpers.js';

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
  constructor(cb, opts) {
    this.cb = cb;
    this.opts = opts;
    this.observed = [];
    this.disconnected = false;
    FakeIO.instances.push(this);
  }
  observe(el) { this.observed.push(el); }
  unobserve() {}
  disconnect() { this.disconnected = true; }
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
const frame = (over = {}) => ({
  cpu_stats: { cpu_usage: { total_usage: 2000 }, system_cpu_usage: 20000, online_cpus: 2 },
  precpu_stats: { cpu_usage: { total_usage: 1000 }, system_cpu_usage: 10000 },
  memory_stats: { usage: 3 * 1048576, limit: 8 * 1048576, stats: { inactive_file: 1048576 } },
  ...over,
});
const defaultRoutes = (over = {}) => ({
  [`GET ${BASE}/stats`]: { text: `${JSON.stringify(frame())}\n` },
  [`GET ${BASE}/logs/count`]: { body: { total: 250 } },
  ...over,
});

let wrapper = null;
let api = null;
afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  FakeWS.instances.length = 0;
  FakeIO.instances.length = 0;
  resetSession();
});

async function mountViewer({ routes = {}, props = {}, c = container() } = {}) {
  signIn(admin);
  api = mockApi(defaultRoutes(routes));
  wrapper = mount(LogViewer, { attachTo: document.body, props: { container: c, ...props } });
  await flush();
}
const ws = () => FakeWS.instances.at(-1);
const send = async (data) => {
  ws().onmessage({ data });
  await flush(1);
};
const lines = () => wrapper.findAll('.log-line').map((l) => l.get('.line-text').text());
const iconBtn = (label) => wrapper.get(`button[aria-label="${label}"]`);
const downloadModal = () => document.body.querySelector('[aria-labelledby="log-download-title"]');
const toast = () => ({ title: sharedState.toast.title, message: sharedState.toast.message, type: sharedState.toast.type });
const searchBox = () => wrapper.get('input[aria-label="Search logs"]');
const level = (name) => byText(wrapper.element, '.level-chip', name);
// Timer-controlled tests cannot use flush() (it relies on setTimeout), so settle with setImmediate.
const settle = async () => {
  for (let i = 0; i < 12; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

test('shows the container header, connects an authenticated socket and moves from Connecting to Live', async () => {
  await mountViewer();
  assert.equal(wrapper.get('.c-name').text(), 'web');
  assert.equal(wrapper.get('.c-id').text(), 'abcdef123456');
  assert.equal(wrapper.get('.stream-status').text(), 'Connecting');
  assert.equal(FakeWS.instances.length, 1);
  assert.equal(ws().url, `ws://localhost:8000/ws/logs/${ID}`);
  assert.deepEqual(ws().protocols, ['lighthouse-auth', secureStorage.getItem('token')]);
  ws().onopen();
  await flush(1);
  assert.equal(wrapper.get('.stream-status').text(), 'Live');
  assert.equal(wrapper.get('.log-empty').text(), 'No log output yet.');
  assert.equal(wrapper.find('.history-end-msg').exists(), false);
});

test('header stats are computed from the stats stream and emitted; CPU colour follows thresholds', async () => {
  await mountViewer();
  assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 1);
  assert.match(wrapper.get('.header-stats-live').text(), /20\.00%/);
  assert.match(wrapper.get('.header-stats-live').text(), /2\.0 Cores/);
  assert.match(wrapper.get('.header-stats-live').text(), /2MB \/ 8MB/);
  assert.deepEqual(wrapper.emitted('stats')[0], [{ id: ID, cpu: 20, memory: 2 * 1048576 }]);
  assert.match(wrapper.get('.h-value').attributes('style'), /--success/);
});

test('stats frames: high CPU turns red, a CPU limit wins over online cores, malformed frames are skipped', async () => {
  const hot = frame({ cpu_stats: { cpu_usage: { total_usage: 9000 }, system_cpu_usage: 20000, online_cpus: 1 } });
  await mountViewer({
    c: container({ cpu_limit: 0.5 }),
    routes: { [`GET ${BASE}/stats`]: { text: `not json\n{"cpu_stats":{}}\n${JSON.stringify(hot)}\n` } },
  });
  assert.match(wrapper.get('.header-stats-live').text(), /80\.00%/);
  assert.match(wrapper.get('.h-value').attributes('style'), /--warning|--error/);
  assert.match(wrapper.get('.header-stats-live').text(), /0\.5 Core/);
  assert.equal(wrapper.emitted('stats').length, 1, 'only valid frames are emitted');
});

test('no stats request for stopped containers, containers without stats capability, or remote ones (which show a badge)', async () => {
  await mountViewer({ c: container({ state: 'exited' }) });
  assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 0);
  assert.equal(wrapper.find('.header-stats-live').exists(), false);
  wrapper.unmount();
  wrapper = null;
  api.restore();

  await mountViewer({ c: container({ capabilities: { stats: false } }) });
  assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 0);
  wrapper.unmount();
  wrapper = null;
  api.restore();

  await mountViewer({ c: container({ is_remote: true, capabilities: { stats: false, logs: true } }) });
  assert.equal(wrapper.get('.remote-stream-badge').text(), 'Remote stream');
  assert.equal(api.callsTo('GET', `${BASE}/logs/count`).length, 0, 'remote workloads have no history count');
});

test('stats stream errors: auth failures are not retried; other failures retry after 5 seconds', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    signIn(admin);
    api = mockApi(defaultRoutes({ [`GET ${BASE}/stats`]: { status: 403, body: { error: 'forbidden' } } }));
    wrapper = mount(LogViewer, { attachTo: document.body, props: { container: container() } });
    await settle();
    t.mock.timers.tick(20000);
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 1, '403 is final');
    wrapper.unmount();
    wrapper = null;
    api.restore();

    api = mockApi(defaultRoutes({ [`GET ${BASE}/stats`]: { status: 500, body: {} } }));
    wrapper = mount(LogViewer, { attachTo: document.body, props: { container: container() } });
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 1);
    t.mock.timers.tick(4999);
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 1);
    t.mock.timers.tick(1);
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 2, 'retried after 5s');
    wrapper.unmount();
    wrapper = null;
    t.mock.timers.tick(60000);
    await settle();
    assert.equal(api.callsTo('GET', `${BASE}/stats`).length, 2, 'no retries after unmount');
  } finally {
    t.mock.timers.reset();
  }
});

test('log chunks are split on newlines, partial lines are held until completed, blank lines are dropped', async () => {
  await mountViewer();
  ws().onopen();
  await send('first line\nsecond ');
  assert.deepEqual(lines(), ['first line']);
  await send('half\n\nthird\n');
  assert.deepEqual(lines(), ['first line', 'second half', 'third']);
  assert.equal(wrapper.findAll('.line-num')[2].text(), '3');
  assert.equal(wrapper.find('.log-empty').exists(), false);
  assert.match(wrapper.get('.history-end-msg, .history-btn-manual').text(), /250/);
});

test('long output only renders the most recent 2000 lines', async () => {
  await mountViewer();
  ws().onopen();
  await send(Array.from({ length: 2005 }, (_, i) => `line-${i}`).join('\n') + '\n');
  assert.equal(wrapper.findAll('.log-line').length, 2000);
  assert.equal(lines()[0], 'line-5');
  assert.match(wrapper.get('.history-btn-manual').text(), /2005 \/ 250/);
});

test('log text is HTML-escaped and ANSI colours are rendered', async () => {
  await mountViewer();
  ws().onopen();
  await send('<img src=x onerror=alert(1)>\n\u001b[31mred text\u001b[0m\n');
  assert.equal(wrapper.find('.line-text img').exists(), false, 'markup in logs is never interpreted');
  assert.match(wrapper.findAll('.line-text')[0].text(), /<img src=x/);
  assert.ok(wrapper.findAll('.line-text')[1].find('span[style*="color"]').exists());
  assert.equal(wrapper.findAll('.line-text')[1].text(), 'red text');
});

test('level chips filter lines by detected severity', async () => {
  await mountViewer();
  ws().onopen();
  await send('2024-01-01T00:00:00Z ERROR disk full\nlevel=warn slow query\nINFO started\n{"level":"debug","msg":"x"}\nplain\n');
  assert.equal(lines().length, 5);
  assert.ok(level('ALL').classes().includes('active'));
  await level('ERROR').trigger('click');
  assert.deepEqual(lines(), ['ERROR disk full']);
  assert.equal(level('ERROR').attributes('aria-pressed'), 'true');
  await level('WARN').trigger('click');
  assert.deepEqual(lines(), ['level=warn slow query']);
  await level('INFO').trigger('click');
  assert.deepEqual(lines(), ['INFO started']);
  await level('DEBUG').trigger('click');
  assert.equal(lines().length, 1);
  await level('ALL').trigger('click');
  assert.equal(lines().length, 5);
});

test('search filters and highlights matches, with regex, case and whole-word modes and a match counter', async () => {
  await mountViewer();
  ws().onopen();
  await send('Error: Disk full\nerror again\nno problem\nterrorism\n');
  await searchBox().setValue('error');
  assert.equal(lines().length, 3, 'case-insensitive by default; substring match');
  assert.ok(wrapper.find('mark.log-highlight').exists());
  assert.match(wrapper.get('.search-count').text(), /\/3$/);

  await iconBtn('Match case').trigger('click');
  assert.equal(lines().length, 2, 'case-sensitive: "error" matches error again + terrorism');
  await iconBtn('Match case').trigger('click');
  await iconBtn('Whole word').trigger('click');
  assert.deepEqual(lines(), ['Error: Disk full', 'error again']);
  await iconBtn('Whole word').trigger('click');

  await searchBox().setValue('^no');
  assert.equal(lines().length, 0, 'regex characters are literal until Regex is on');
  assert.equal(wrapper.get('.search-count').text(), '0');
  await iconBtn('Regular expression').trigger('click');
  assert.deepEqual(lines(), ['no problem']);
  assert.equal(iconBtn('Regular expression').attributes('aria-pressed'), 'true');

  await searchBox().setValue('(unclosed');
  assert.ok(wrapper.get('.text-error').text().length > 0, 'an invalid regex shows a message');
  assert.equal(lines().length, 4, 'and does not filter anything');
  await searchBox().setValue('x'.repeat(257));
  assert.match(wrapper.get('.text-error').text(), /256 characters/);
  await searchBox().setValue('');
  assert.equal(wrapper.find('.text-error').exists(), false);
  assert.equal(wrapper.find('.search-count').exists(), false);
});

test('Previous/Next cycle through matches and scroll the active one into view', async () => {
  await mountViewer();
  ws().onopen();
  await send('hit one\nmiss\nhit two\nhit three\n');
  await searchBox().setValue('hit');
  assert.equal(wrapper.get('.search-count').text().endsWith('/3'), true);
  const scrolled = [];
  window.HTMLElement.prototype.scrollIntoView = function scrollIntoView() { scrolled.push(this.id); };
  await iconBtn('Next match').trigger('click');
  assert.equal(wrapper.get('.search-count').text(), '1/3');
  assert.ok(wrapper.findAll('.log-line')[0].classes().includes('active-match'));
  await iconBtn('Next match').trigger('click');
  assert.equal(wrapper.get('.search-count').text(), '2/3');
  assert.ok(wrapper.findAll('.log-line')[1].classes().includes('active-match'), 'the second visible line is the second match');
  await iconBtn('Next match').trigger('click');
  await iconBtn('Next match').trigger('click');
  assert.equal(wrapper.get('.search-count').text(), '1/3', 'wraps around');
  await iconBtn('Previous match').trigger('click');
  assert.equal(wrapper.get('.search-count').text(), '3/3');
  assert.ok(scrolled.length >= 4);
  window.HTMLElement.prototype.scrollIntoView = function scrollIntoView() {};
});

test('pausing buffers new lines and resuming appends them in order', async () => {
  await mountViewer();
  ws().onopen();
  await send('before\n');
  await iconBtn('Pause stream').trigger('click');
  assert.equal(iconBtn('Resume stream').attributes('aria-pressed'), 'true');
  await send('during one\nduring two\n');
  assert.deepEqual(lines(), ['before']);
  assert.match(iconBtn('Resume stream').attributes('data-tooltip'), /2 buffered/);
  await iconBtn('Resume stream').trigger('click');
  assert.deepEqual(lines(), ['before', 'during one', 'during two']);
  await send('after\n');
  assert.equal(lines().at(-1), 'after');
});

test('timestamps can be shown, line wrap toggled, and the view cleared', async () => {
  await mountViewer();
  ws().onopen();
  await send('2024-03-05T10:30:00.123Z hello\nno timestamp\n');
  assert.equal(wrapper.find('.line-ts').exists(), false);
  assert.deepEqual(lines(), ['hello', 'no timestamp'], 'the Docker timestamp prefix is hidden by default');
  await iconBtn('Toggle timestamps').trigger('click');
  assert.equal(wrapper.findAll('.line-ts').length, 1);
  assert.equal(wrapper.get('.line-ts').text(), '2024-03-05T10:30:00.123Z');
  assert.equal(iconBtn('Toggle timestamps').attributes('aria-pressed'), 'true');
  assert.equal(wrapper.get('.log-content').classes().includes('log-wrap'), false);
  await iconBtn('Toggle line wrap').trigger('click');
  assert.ok(wrapper.get('.log-content').classes().includes('log-wrap'));
  await iconBtn('Clear view').trigger('click');
  assert.equal(wrapper.findAll('.log-line').length, 0);
  assert.equal(wrapper.get('.log-empty').text(), 'No log output yet.');
  await send('fresh\n');
  assert.deepEqual(lines(), ['fresh']);
});

test('clicking a JSON line expands a pretty-printed copy; plain lines do not expand', async () => {
  await mountViewer();
  ws().onopen();
  await send('{"level":"info","msg":"hi","n":1}\nplain\n');
  await wrapper.findAll('.line-text')[1].trigger('click');
  assert.equal(wrapper.find('.json-pretty-box').exists(), false);
  await wrapper.findAll('.line-text')[0].trigger('click');
  assert.match(wrapper.get('.json-pretty-box').text(), /"msg": "hi"/);
  await wrapper.findAll('.line-text')[0].trigger('click');
  assert.equal(wrapper.find('.json-pretty-box').exists(), false, 'click again collapses');
});

test('full screen toggles with the button and exits on Escape', async () => {
  await mountViewer();
  await iconBtn('Full screen').trigger('click');
  assert.ok(wrapper.get('.log-viewer').classes().includes('fullscreen'));
  assert.ok(wrapper.find('button[aria-label="Exit full screen"]').exists());
  await wrapper.get('.log-viewer').trigger('keydown', { key: 'Escape' });
  assert.equal(wrapper.get('.log-viewer').classes().includes('fullscreen'), false);
});

test('Close emits close only when showClose is set; compact header is a class', async () => {
  await mountViewer();
  assert.equal(wrapper.find('button[aria-label="Close viewer"]').exists(), false);
  assert.equal(wrapper.get('.viewer-header').classes().includes('compact-header'), false);
  wrapper.unmount();
  wrapper = null;
  api.restore();
  await mountViewer({ props: { showClose: true, compactHeader: true } });
  await iconBtn('Close viewer').trigger('click');
  assert.equal(wrapper.emitted('close').length, 1);
  assert.ok(wrapper.get('.viewer-header').classes().includes('compact-header'));
});

// ---- history ----

const stamp = (n) => `2024-01-02T09:${String(n).padStart(2, '0')}:00.000Z`;
const olderPage = (count) => Array.from({ length: count }, (_, i) => `${stamp(i)} old-${i}`);

test('reaching the top loads older lines before the earliest timestamp, de-duplicates and preserves order', async () => {
  const first = '2024-01-02T10:00:00.000Z first';
  await mountViewer({ routes: { [`GET ${BASE}/logs`]: { body: [...olderPage(99), first] } } });
  ws().onopen();
  await send(`${first}\n2024-01-02T10:00:01.000Z second\n`);
  assert.equal(FakeIO.instances.length, 1);
  assert.equal(FakeIO.instances[0].observed.length, 1, 'the sentinel is observed');
  FakeIO.instances[0].cb([{ isIntersecting: false }]);
  await flush();
  assert.equal(api.callsTo('GET', `${BASE}/logs`).length, 0, 'nothing loads until the sentinel is visible');
  FakeIO.instances[0].cb([{ isIntersecting: true }]);
  await flush();
  const [req] = api.callsTo('GET', `${BASE}/logs`);
  assert.deepEqual(req.query, { tail: '100', until: '2024-01-02T10:00:00.000Z' });
  assert.equal(lines().length, 101, '99 new lines + the 2 existing; the duplicate boundary line is dropped');
  assert.equal(lines()[0], 'old-0');
  assert.equal(lines().at(-1), 'second');
  assert.ok(wrapper.find('.history-btn-manual').exists(), 'a full page means there may be more');

  FakeIO.instances[0].cb([{ isIntersecting: true }]);
  await flush();
  assert.equal(api.callsTo('GET', `${BASE}/logs`).length, 2, 'the new earliest line is used for the next page');
});

test('a short or empty history page ends history and says so', async () => {
  await mountViewer({ routes: { [`GET ${BASE}/logs`]: { body: [`${stamp(1)} older`] } } });
  ws().onopen();
  await send('2024-01-02T10:00:00.000Z first\n');
  await byText(wrapper.element, 'button', 'Load more history').trigger('click');
  await flush();
  assert.equal(lines()[0], 'older');
  assert.equal(wrapper.find('.history-btn-manual').exists(), false);
  assert.match(wrapper.get('.history-end-msg').text(), /Beginning of history reached \(250 logs\)/);

  wrapper.unmount();
  wrapper = null;
  api.restore();
  FakeWS.instances.length = 0;
  await mountViewer({ routes: { [`GET ${BASE}/logs`]: { body: [] } } });
  ws().onopen();
  await send('2024-01-02T10:00:00.000Z first\n');
  await byText(wrapper.element, 'button', 'Load more history').trigger('click');
  await flush();
  assert.match(wrapper.get('.history-end-msg').text(), /Beginning of history reached/);
});

test('history is not requested without a timestamped first line, and only one load runs at a time', async () => {
  const g = gate();
  await mountViewer({ routes: { [`GET ${BASE}/logs`]: held(g, { body: olderPage(100) }) } });
  ws().onopen();
  await send('no timestamp here\n');
  await byText(wrapper.element, 'button', 'Load more history').trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', `${BASE}/logs`).length, 0);

  await iconBtn('Clear view').trigger('click');
  await send('2024-01-02T10:00:00.000Z first\n');
  byText(wrapper.element, 'button', 'Load more history').element.click();
  await flush(1);
  assert.match(wrapper.get('.history-loading-indicator').text(), /Fetching history/);
  assert.equal(wrapper.find('.history-btn-manual').exists(), false, 'the button is replaced while loading');
  FakeIO.instances[0].cb([{ isIntersecting: true }]);
  await flush(1);
  assert.equal(api.callsTo('GET', `${BASE}/logs`).length, 1, 'no overlapping history requests');
  g.release();
  await flush();
  assert.equal(wrapper.find('.history-loading-indicator').exists(), false);
});

test('history load failures are toasted and can be retried: 403 body, fallback, network', async () => {
  await mountViewer({ routes: { [`GET ${BASE}/logs`]: { status: 403, body: { error: 'log access denied' } } } });
  ws().onopen();
  await send('2024-01-02T10:00:00.000Z first\n');
  const load = () => byText(wrapper.element, 'button', 'Load more history');
  await load().trigger('click');
  await flush();
  assert.deepEqual(toast(), { title: 'Logs', message: 'log access denied', type: 'error' });
  assert.ok(load(), 'still offered after a failure');

  api.restore();
  api = mockApi(defaultRoutes({ [`GET ${BASE}/logs`]: { status: 500, text: 'x' } }));
  await load().trigger('click');
  await flush();
  assert.equal(toast().message, 'Could not load older log lines.');

  api.restore();
  api = mockApi(defaultRoutes({ [`GET ${BASE}/logs`]: { networkError: true } }));
  await load().trigger('click');
  await flush();
  assert.equal(toast().message, 'Could not reach the server to load older log lines.');
});

test('remote containers have no history and say so', async () => {
  await mountViewer({ c: container({ is_remote: true, capabilities: { stats: false } }) });
  ws().onopen();
  await send('line\n');
  assert.equal(wrapper.find('.history-btn-manual').exists(), false);
  assert.match(wrapper.get('.history-end-msg').text(), /Remote stream · last 100 lines/);
  assert.equal(api.callsTo('GET', `${BASE}/logs`).length, 0);
});

// ---- download ----

function stubDownloads(t) {
  const blobs = [];
  const clicked = [];
  const revoked = [];
  const delayed = [];
  const orig = {
    create: URL.createObjectURL,
    revoke: URL.revokeObjectURL,
    click: window.HTMLAnchorElement.prototype.click,
    timeout: globalThis.setTimeout,
  };
  URL.createObjectURL = (b) => { blobs.push(b); return `blob:${blobs.length}`; };
  URL.revokeObjectURL = (u) => revoked.push(u);
  window.HTMLAnchorElement.prototype.click = function click() { clicked.push({ href: this.href, download: this.download }); };
  globalThis.setTimeout = (fn, ms, ...rest) => (ms === 10000 ? (delayed.push(fn), 0) : orig.timeout(fn, ms, ...rest));
  t.after(() => {
    URL.createObjectURL = orig.create;
    URL.revokeObjectURL = orig.revoke;
    window.HTMLAnchorElement.prototype.click = orig.click;
    globalThis.setTimeout = orig.timeout;
  });
  return { blobs, clicked, revoked, delayed };
}

test('the download dialog opens, exports the buffered lines as TXT or JSON without ANSI codes, and closes', async (t) => {
  const d = stubDownloads(t);
  await mountViewer();
  ws().onopen();
  await send('plain\n\u001b[31mcoloured\u001b[0m\n');
  await iconBtn('Download logs').trigger('click');
  await flush(1);
  assert.ok(downloadModal());
  assert.match(downloadModal().textContent, /Export buffer for\s*web/);
  assert.equal(document.activeElement, byText(downloadModal(), 'button', 'TXT').element, 'focus starts inside the dialog');
  byText(downloadModal(), 'button', 'TXT').element.click();
  await flush(1);
  assert.equal(downloadModal(), null, 'the dialog closes after exporting');
  assert.equal(await d.blobs[0].text(), 'plain\ncoloured');
  assert.equal(d.blobs[0].type, 'text/plain');
  assert.deepEqual(d.clicked[0], { href: 'blob:1', download: 'web_logs.txt' });

  await iconBtn('Download logs').trigger('click');
  await flush(1);
  byText(downloadModal(), 'button', 'JSON').element.click();
  await flush(1);
  assert.deepEqual(JSON.parse(await d.blobs[1].text()), ['plain', 'coloured']);
  assert.equal(d.blobs[1].type, 'application/json');
  assert.equal(d.clicked[1].download, 'web_logs.json');
  d.delayed.forEach((fn) => fn());
  assert.deepEqual(d.revoked, ['blob:1', 'blob:2'], 'object URLs are released');
});

test('Close and Escape dismiss the download dialog without downloading', async (t) => {
  const d = stubDownloads(t);
  await mountViewer();
  await iconBtn('Download logs').trigger('click');
  await flush(1);
  await byText(downloadModal(), 'button', 'Close').trigger('click');
  assert.equal(downloadModal(), null);
  await iconBtn('Download logs').trigger('click');
  await flush(1);
  key(downloadModal(), 'Escape');
  await flush(1);
  assert.equal(downloadModal(), null);
  await iconBtn('Download logs').trigger('click');
  await flush(1);
  downloadModal().parentElement.click();
  await flush(1);
  assert.equal(downloadModal(), null);
  assert.equal(d.blobs.length, 0);
});

test('full-history download fetches the server file once, then closes; failures are toasted and retryable', async (t) => {
  const d = stubDownloads(t);
  const g = gate();
  await mountViewer({ routes: { [`GET ${BASE}/logs/download`]: held(g, { text: 'FULL LOG' }) } });
  await iconBtn('Download logs').trigger('click');
  await flush(1);
  const full = () => byText(downloadModal(), 'button', 'Full History');
  full().element.click();
  await flush(1);
  assert.equal(byText(downloadModal(), 'button', 'Preparing download...').disabled, true);
  byText(downloadModal(), 'button', 'Preparing download...').element.click();
  g.release();
  await flush();
  assert.equal(api.callsTo('GET', `${BASE}/logs/download`).length, 1);
  assert.equal(await d.blobs[0].text(), 'FULL LOG');
  assert.equal(d.clicked[0].download, 'web_full.log');
  assert.equal(downloadModal(), null);

  api.restore();
  api = mockApi(defaultRoutes({ [`GET ${BASE}/logs/download`]: { status: 403, body: { error: 'download denied' } } }));
  await iconBtn('Download logs').trigger('click');
  await flush(1);
  full().element.click();
  await flush();
  assert.deepEqual(toast(), { title: 'Download failed', message: 'download denied', type: 'error' });
  assert.ok(downloadModal(), 'the dialog stays so the user can retry');
  assert.equal(full().disabled, false);

  api.restore();
  api = mockApi(defaultRoutes({ [`GET ${BASE}/logs/download`]: { status: 500, text: 'x' } }));
  full().element.click();
  await flush();
  assert.equal(toast().message, 'HTTP 500');

  api.restore();
  api = mockApi(defaultRoutes({ [`GET ${BASE}/logs/download`]: { networkError: true } }));
  full().element.click();
  await flush();
  assert.equal(toast().message, 'Could not reach the server.');
});

test('remote containers cannot download the full history', async () => {
  await mountViewer({ c: container({ is_remote: true, capabilities: { stats: false } }) });
  await iconBtn('Download logs').trigger('click');
  await flush(1);
  assert.ok(byText(downloadModal(), 'button', 'TXT'));
  assert.equal(byText(downloadModal(), 'button', 'Full History'), undefined);
});

// ---- connection lifecycle ----

test('a dropped connection reconnects with backoff while running, and resets after a long-lived session', async (t) => {
  await mountViewer();
  const first = ws();
  first.onopen();
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  try {
    first.onclose();
    await nextTick();
    assert.equal(wrapper.get('.stream-status').text(), 'Reconnecting');
    t.mock.timers.tick(2999);
    assert.equal(FakeWS.instances.length, 1);
    t.mock.timers.tick(1);
    assert.equal(FakeWS.instances.length, 2, 'first retry after 3s');

    FakeWS.instances[1].onclose();
    t.mock.timers.tick(5999);
    assert.equal(FakeWS.instances.length, 2);
    t.mock.timers.tick(1);
    assert.equal(FakeWS.instances.length, 3, 'second retry after 6s');

    FakeWS.instances[2].onopen();
    await nextTick();
    assert.equal(wrapper.get('.stream-status').text(), 'Live');
    t.mock.timers.tick(11000);
    FakeWS.instances[2].onclose();
    t.mock.timers.tick(3000);
    assert.equal(FakeWS.instances.length, 4, 'a connection that lasted >10s resets the backoff');
  } finally {
    t.mock.timers.reset();
  }
});

test('an unexpected close flushes a trailing partial line; the stale socket is detached on reconnect', async (t) => {
  await mountViewer();
  const first = ws();
  first.onopen();
  await send('complete\npartial');
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    first.onclose();
    await nextTick();
    assert.deepEqual(lines(), ['complete', 'partial']);
    t.mock.timers.tick(3000);
    assert.equal(FakeWS.instances.length, 2);
    first.onmessage?.({ data: 'ghost\n' });
    await nextTick();
    assert.ok(!lines().includes('ghost'), 'messages from a replaced socket are ignored');
  } finally {
    t.mock.timers.reset();
  }
});

test('a stopped container ends the stream without reconnecting; starting it again reconnects', async (t) => {
  await mountViewer({ c: container({ state: 'exited' }) });
  const first = ws();
  first.onopen();
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    first.onclose();
    await nextTick();
    assert.equal(wrapper.get('.stream-status').text(), 'Stream ended');
    t.mock.timers.tick(60000);
    assert.equal(FakeWS.instances.length, 1);
    assert.equal(wrapper.get('.log-empty').text(), 'Stream ended');
    await wrapper.setProps({ container: container({ state: 'running' }) });
    await nextTick();
    assert.equal(FakeWS.instances.length, 2, 'becoming running reconnects a closed stream');
  } finally {
    t.mock.timers.reset();
  }
});

test('containers without log capability show the stream as unavailable and open no socket', async () => {
  await mountViewer({ c: container({ capabilities: { logs: false } }) });
  assert.equal(FakeWS.instances.length, 0);
  assert.equal(wrapper.get('.stream-status').text(), 'Stream unavailable');
  assert.equal(wrapper.get('.log-empty').text(), 'Stream unavailable');
});

test('switching container clears the buffer, reconnects to the new id and reloads the count', async () => {
  await mountViewer();
  ws().onopen();
  await send('old line\n');
  const previous = ws();
  api.restore();
  api = mockApi(defaultRoutes({ 'GET /api/containers/other/logs/count': { body: { total: 5 } }, 'GET /api/containers/other/stats': { text: '' } }));
  await wrapper.setProps({ container: container({ id: 'other', name: 'other' }) });
  await flush();
  assert.equal(FakeWS.instances.length, 2);
  assert.equal(ws().url, 'ws://localhost:8000/ws/logs/other');
  assert.equal(previous.closed, true, 'the old socket is closed');
  assert.equal(wrapper.findAll('.log-line').length, 0);
  assert.equal(wrapper.get('.c-name').text(), 'other');
  assert.equal(api.callsTo('GET', '/api/containers/other/logs/count').length, 1);
});

test('unmounting closes the socket, stops reconnecting and disconnects the observer', async (t) => {
  await mountViewer();
  const socket = ws();
  socket.onopen();
  const observer = FakeIO.instances[0];
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    wrapper.unmount();
    wrapper = null;
    assert.equal(socket.closed, true);
    assert.equal(socket.onclose, null);
    assert.equal(observer.disconnected, true);
    t.mock.timers.tick(60000);
    assert.equal(FakeWS.instances.length, 1);
  } finally {
    t.mock.timers.reset();
  }
});

test('unmounting while a reconnect is pending cancels it', async (t) => {
  await mountViewer();
  const socket = ws();
  socket.onopen();
  t.mock.timers.enable({ apis: ['setTimeout'] });
  try {
    socket.onclose();
    wrapper.unmount();
    wrapper = null;
    t.mock.timers.tick(60000);
    assert.equal(FakeWS.instances.length, 1);
  } finally {
    t.mock.timers.reset();
  }
});

test('Resume Scroll appears when the user scrolls up and returns to the bottom on click', async () => {
  await mountViewer();
  ws().onopen();
  await send('a\nb\n');
  assert.equal(wrapper.find('.resume-scroll-btn').exists(), false);
  const pane = wrapper.get('.log-content').element;
  Object.defineProperty(pane, 'scrollHeight', { configurable: true, value: 1000 });
  Object.defineProperty(pane, 'clientHeight', { configurable: true, value: 100 });
  pane.scrollTop = 0;
  await wrapper.get('.log-content').trigger('scroll');
  assert.ok(wrapper.find('.resume-scroll-btn').exists());
  await wrapper.get('.resume-scroll-btn').trigger('click');
  assert.equal(pane.scrollTop, 1000);
  assert.equal(wrapper.find('.resume-scroll-btn').exists(), false);
});
