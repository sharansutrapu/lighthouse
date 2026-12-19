import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, signIn } from './_helpers.js';

const { default: ShellSessionsView } = await import('../../../src/features/audit/ShellSessionsView.vue');

let wrapper;
let api;
const restores = [];

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  while (restores.length) restores.pop()();
  globalThis.__terminals = [];
  resetState();
});

const terminals = () => globalThis.__terminals || [];
const session = (over = {}) => ({ id: 'aaaaaaaaaaaa1111', username: 'alice', container_name: 'web', shell: '/bin/sh', started_at: new Date().toISOString(), duration_ms: 1000, bytes: 10, status: 'ended', recording_size: 100, ...over });
const cast = (header, events) => [JSON.stringify(header), ...events.map((e) => JSON.stringify(e))].join('\n');
const CAST = cast({ version: 2, width: 40, height: 10 }, [[0.5, 'o', 'hello'], [1.5, 'o', 'world']]);

function routes(over = {}) {
  return {
    'GET /api/admin/shell-sessions': { body: { items: [session()] } },
    'GET /api/admin/shell-sessions/:id/cast': { text: CAST },
    ...over,
  };
}

// Frames only run when the test says so, and cancelling does not drop a queued callback,
// which lets a test deliver a frame that was already scheduled when the user paused.
function frames() {
  const original = { raf: globalThis.requestAnimationFrame, caf: globalThis.cancelAnimationFrame };
  const queue = [];
  globalThis.requestAnimationFrame = (cb) => { queue.push(cb); return queue.length; };
  globalThis.cancelAnimationFrame = () => {};
  restores.push(() => {
    globalThis.requestAnimationFrame = original.raf;
    globalThis.cancelAnimationFrame = original.caf;
  });
  return {
    last: () => queue[queue.length - 1],
    count: () => queue.length,
    run(cb, ms) { cb(performance.now() + ms); },
  };
}

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(ShellSessionsView, { path: '/admin/shell-sessions' });
  wrapper = mounted.wrapper;
}

const modal = () => document.body.querySelector('[role="dialog"]');
const modalButton = (label) => [...modal().querySelectorAll('button')].find((b) => b.textContent.trim() === label);
const timeReadout = () => modal().querySelector('.time-readout').textContent.replace(/\s+/g, ' ').trim();
const openReplay = async () => {
  buttonByText($$(wrapper, 'tbody tr')[0], 'Replay').click();
  await flush(8);
};

test('small sizes are shown in bytes and an impossible duration falls back to a dash', async () => {
  api = mockApi(routes({ 'GET /api/admin/shell-sessions': { body: { items: [session({ bytes: 500, duration_ms: -5 })] } } }));
  await mountView();
  const row = $(wrapper, 'tbody tr').textContent;
  assert.match(row, /500 B/);
  assert.match(row, /—/);
});

test('a null list answer shows the empty message', async () => {
  api = mockApi(routes({ 'GET /api/admin/shell-sessions': { text: 'null' } }));
  await mountView();
  assert.match(wrapper.text(), /No shell sessions recorded yet/);
  assert.equal($(wrapper, '[role="alert"]'), null);
});

test('a recording whose header has no size opens an 80x24 terminal and rewinds to that size', async () => {
  frames();
  api = mockApi(routes({ 'GET /api/admin/shell-sessions/:id/cast': { text: cast({ version: 2 }, [[0.5, 'o', 'a'], [1.5, 'o', 'b']]) } }));
  await mountView();
  await openReplay();
  const term = terminals()[0];
  assert.deepEqual([term.options.cols, term.options.rows], [80, 24]);
  const scrubber = $(modal(), 'input[type="range"]');
  scrubber.value = '1.5';
  scrubber.dispatchEvent(new Event('input', { bubbles: true }));
  await flush(1);
  scrubber.value = '0.5';
  scrubber.dispatchEvent(new Event('input', { bubbles: true }));
  await flush(1);
  assert.equal(term.resets, 1);
  assert.deepEqual(term.resizes.at(-1), [80, 24]);
});

test('pressing Play after the recording has finished starts again from the beginning', async () => {
  const f = frames();
  api = mockApi(routes());
  await mountView();
  await openReplay();
  f.run(f.last(), 5000);
  await flush(1);
  assert.match(timeReadout(), /^00:01\.5 \/ 00:01\.5$/);
  modalButton('Play').click();
  await flush(1);
  assert.match(timeReadout(), /^00:00\.0 \/ 00:01\.5$/);
  assert.ok(modalButton('Pause'));
  const term = terminals()[0];
  assert.equal(term.resets, 1, 'the terminal was rewound');
});

test('a frame that was already queued when the user paused does not move the clock', async () => {
  const f = frames();
  api = mockApi(routes());
  await mountView();
  await openReplay();
  const queued = f.last();
  modalButton('Pause').click();
  await flush(1);
  const before = timeReadout();
  f.run(queued, 800);
  await flush(1);
  assert.equal(timeReadout(), before);
  assert.ok(modalButton('Play'));
});

test('a superseded recording that fails afterwards does not replace the newer one with an error', async () => {
  frames();
  const gate = deferred();
  const calls = [];
  api = mockApi(routes({
    'GET /api/admin/shell-sessions': { body: { items: [session({ id: 'one111111111' }), session({ id: 'two222222222', username: 'bob' })] } },
    'GET /api/admin/shell-sessions/:id/cast': async (req) => {
      calls.push(req.path);
      if (req.path.includes('one111111111')) {
        await gate.promise;
        return { networkError: true };
      }
      return { text: CAST };
    },
  }));
  await mountView();
  buttonByText($$(wrapper, 'tbody tr')[0], 'Replay').click();
  await flush(2);
  buttonByText($$(wrapper, 'tbody tr')[1], 'Replay').click();
  await flush(8);
  gate.release();
  await flush(4);
  assert.equal(calls.length, 2);
  assert.equal(modal().querySelector('[role="alert"]'), null);
  assert.match(modal().textContent, /bob/);
});
