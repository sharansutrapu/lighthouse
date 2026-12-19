import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mockApi } from '../../helpers/mockApi.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, mountWithRouter, resetState, setValue, signIn } from './_helpers.js';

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

const sessions = () => [
  { id: 'aaaaaaaaaaaa1111', username: 'alice', container_name: 'web', node_id: '', shell: '/bin/sh', started_at: new Date().toISOString(), duration_ms: 125000, bytes: 2048, status: 'active', recording_size: 0 },
  { id: 'bbbbbbbbbbbb2222', username: 'bob', container_name: 'db', node_id: 'edge-1', shell: '/bin/bash', started_at: new Date().toISOString(), duration_ms: 0, bytes: 3 * 1024 * 1024, truncated: true, status: 'ended', recording_size: 500 },
  { id: 'cccccccccccc3333', username: 'carol', container_name: 'cache', shell: 'sh', started_at: null, status: 'terminated', recording_size: 0 },
];
const CAST = [
  JSON.stringify({ version: 2, width: 40, height: 10 }),
  JSON.stringify([0.5, 'o', 'hello\r\n']),
  JSON.stringify([1.5, 'o', 'world\r\n']),
  JSON.stringify([2, 'r', '50x12']),
  'not json',
].join('\n');

function routes(over = {}) {
  return {
    'GET /api/admin/shell-sessions': { body: { items: sessions(), record_input: false } },
    'GET /api/admin/shell-sessions/:id/cast': { text: CAST },
    ...over,
  };
}

// A manual animation-frame queue keeps playback deterministic.
function fakeFrames() {
  const original = { raf: globalThis.requestAnimationFrame, caf: globalThis.cancelAnimationFrame };
  const queue = new Map();
  let next = 1;
  globalThis.requestAnimationFrame = (cb) => { queue.set(next, cb); return next++; };
  globalThis.cancelAnimationFrame = (id) => { queue.delete(id); };
  restores.push(() => {
    globalThis.requestAnimationFrame = original.raf;
    globalThis.cancelAnimationFrame = original.caf;
  });
  return {
    pending: () => queue.size,
    step(ms) {
      const callbacks = [...queue.values()];
      queue.clear();
      const now = performance.now() + ms;
      for (const cb of callbacks) cb(now);
    },
  };
}

async function mountView() {
  signIn({ id: 1, username: 'root', is_admin: true });
  const mounted = await mountWithRouter(ShellSessionsView, { path: '/admin/shell-sessions' });
  wrapper = mounted.wrapper;
  return mounted;
}

const lists = () => api.callsTo('GET', '/api/admin/shell-sessions');
const rowFor = (text) => $$(wrapper, 'tbody tr').find((r) => r.textContent.includes(text));
const modal = () => document.body.querySelector('[role="dialog"]');
const modalButton = (label) => [...modal().querySelectorAll('button')].find((b) => b.textContent.trim() === label);
const timeReadout = () => modal().querySelector('.time-readout').textContent.replace(/\s+/g, ' ').trim();

test('lists sessions with user, container, node, shell, duration, size and status', async () => {
  api = mockApi(routes());
  await mountView();
  assert.deepEqual(lists()[0].query, { limit: '200' });
  assert.equal($$(wrapper, 'tbody tr').length, 3);
  const alice = rowFor('alice');
  assert.match(alice.textContent, /aaaaaaaaaaaa/);
  assert.match(alice.textContent, /local/);
  assert.match(alice.textContent, /\/bin\/sh/);
  assert.match(alice.textContent, /2m 05s/);
  assert.match(alice.textContent, /2\.0 KiB/);
  assert.equal($(alice, '.status-pill').textContent, 'active');
  const bob = rowFor('bob');
  assert.match(bob.textContent, /edge-1/);
  assert.match(bob.textContent, /3\.00 MiB/);
  assert.match(bob.textContent, /truncated/);
  assert.match(rowFor('carol').textContent, /—/, 'missing start time and duration');
  assert.equal($(wrapper, '.warning-banner'), null);
});

test('shows a banner when keystroke recording is enabled', async () => {
  api = mockApi(routes({ 'GET /api/admin/shell-sessions': { body: { items: [], record_input: true } } }));
  await mountView();
  assert.match($(wrapper, '.warning-banner').textContent, /shell\.record_input/);
});

test('loading, empty, filtered-empty and error states have their own messages', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/shell-sessions': async () => { await gate.promise; return { body: { items: [] } }; } }));
  await mountView();
  assert.match(wrapper.text(), /Loading shell sessions/);
  assert.equal(buttonByText(wrapper, 'Loading').disabled, true);
  gate.release();
  await flush();
  assert.match(wrapper.text(), /No shell sessions recorded yet/);

  buttonByText(wrapper, 'active').click();
  await flush();
  assert.match(wrapper.text(), /No shell session matches these filters/);
});

test('errors (403, 500, network) show an alert, a fallback cell message and a working Try again', async () => {
  let fail = true;
  api = mockApi(routes({ 'GET /api/admin/shell-sessions': () => (fail ? { status: 403, body: { error: 'Administrator access required' } } : { body: { items: sessions() } }) }));
  await mountView();
  assert.match($(wrapper, '[role="alert"]').textContent, /Administrator access required/);
  assert.match(wrapper.text(), /Shell sessions could not be loaded/);
  fail = false;
  buttonByText($(wrapper, '[role="alert"]'), 'Try again').click();
  await flush();
  assert.equal($(wrapper, '[role="alert"]'), null);
  assert.equal($$(wrapper, 'tbody tr').length, 3);
  wrapper.unmount();
  api.restore();

  api = mockApi(routes({ 'GET /api/admin/shell-sessions': { networkError: true } }));
  await mountView();
  assert.match($(wrapper, '[role="alert"]').textContent, /server is unreachable/);
});

test('status chips and the username filter are sent to the API', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(wrapper, 'terminated').click();
  await flush();
  assert.equal(lists()[1].query.status, 'terminated');
  buttonByText(wrapper, 'terminated').click();
  await flush();
  assert.equal(lists().length, 2, 'clicking the active chip does nothing');
  buttonByText(wrapper, 'all').click();
  await flush();
  assert.equal(lists()[2].query.status, undefined);

  const input = $(wrapper, '[aria-label="Filter by username"]');
  setValue(input, '  alice ');
  input.dispatchEvent(new Event('change', { bubbles: true }));
  await flush();
  assert.equal(lists()[3].query.user, 'alice');
});

test('an older list answer never replaces a newer filter\'s result', async () => {
  const slow = deferred();
  api = mockApi(routes({
    'GET /api/admin/shell-sessions': async (req) => {
      if (req.query.status === 'active') {
        await slow.promise;
        return { body: { items: [{ ...sessions()[0], username: 'slow-active' }] } };
      }
      if (req.query.status === 'ended') return { body: { items: [{ ...sessions()[1], username: 'fast-ended' }] } };
      return { body: { items: sessions() } };
    },
  }));
  await mountView();
  buttonByText(wrapper, 'active').click();
  await flush(1);
  buttonByText(wrapper, 'ended').click();
  await flush();
  slow.release();
  await flush();
  assert.match(wrapper.text(), /fast-ended/);
  assert.doesNotMatch(wrapper.text(), /slow-active/);
});

test('only active sessions can be terminated; replay needs a recording or a finished session', async () => {
  api = mockApi(routes());
  await mountView();
  assert.ok(buttonByText(rowFor('alice'), 'Terminate'));
  assert.equal(buttonByText(rowFor('alice'), 'Replay'), undefined, 'active and nothing recorded yet');
  assert.equal(buttonByText(rowFor('bob'), 'Terminate'), undefined);
  assert.ok(buttonByText(rowFor('bob'), 'Replay'));
  assert.ok(buttonByText(rowFor('carol'), 'Replay'), 'ended sessions are replayable');
});

test('terminate asks for confirmation; Cancel sends nothing; Confirm posts and refreshes', async () => {
  api = mockApi(routes({ 'POST /api/admin/shell-sessions/:id/terminate': { body: {} } }));
  await mountView();
  buttonByText(rowFor('alice'), 'Terminate').click();
  await flush();
  buttonByText(rowFor('alice'), 'Cancel').click();
  await flush();
  assert.equal(api.calls.filter((c) => c.method === 'POST').length, 0);

  buttonByText(rowFor('alice'), 'Terminate').click();
  await flush();
  buttonByText(rowFor('alice'), 'Confirm').click();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/shell-sessions/aaaaaaaaaaaa1111/terminate').length, 1);
  assert.equal(sharedState.toast.title, 'Terminated');
  assert.match(sharedState.toast.message, /aaaaaaaaaaaa terminated/);
  assert.equal(lists().length, 2);
  assert.ok(buttonByText(rowFor('alice'), 'Terminate'), 'confirmation closed');
});

test('terminate failures show an error toast and still refresh; a second confirm cannot double-send', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'POST /api/admin/shell-sessions/:id/terminate': async () => { await gate.promise; return { status: 404, body: { error: 'Session already ended' } }; } }));
  await mountView();
  buttonByText(rowFor('alice'), 'Terminate').click();
  await flush();
  buttonByText(rowFor('alice'), 'Confirm').click();
  await flush(1);
  const stopping = buttonByText(rowFor('alice'), 'Stopping');
  assert.equal(stopping.disabled, true);
  assert.equal(buttonByText(rowFor('alice'), 'Cancel').disabled, true);
  stopping.click();
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/shell-sessions/aaaaaaaaaaaa1111/terminate').length, 1);
  assert.equal(sharedState.toast.type, 'error');
  assert.equal(sharedState.toast.message, 'Session already ended');
  assert.equal(lists().length, 2);
});

test('Refresh reloads the list', async () => {
  api = mockApi(routes());
  await mountView();
  buttonByText(wrapper, 'Refresh').click();
  await flush();
  assert.equal(lists().length, 2);
});

// ---- replay ---------------------------------------------------------------

async function openReplay(who = 'bob') {
  buttonByText(rowFor(who), 'Replay').click();
  await flush(8);
}

test('Replay loads the recording, opens a labelled dialog and shows the event count and duration', async () => {
  const frames = fakeFrames();
  api = mockApi(routes());
  await mountView();
  await openReplay('bob');
  assert.equal(api.callsTo('GET', '/api/admin/shell-sessions/bbbbbbbbbbbb2222/cast').length, 1);
  assert.equal(modal().getAttribute('aria-modal'), 'true');
  assert.equal(modal().getAttribute('aria-label'), 'Shell Session Replay');
  assert.match(modal().textContent, /Replay: db \(bob\)/);
  assert.match(modal().textContent, /Session bbbbbbbbbbbb2222/);
  assert.match(modal().textContent, /3 events/, 'the corrupt line is skipped');
  assert.match(modal().textContent, /Recording capped at 5 MiB/);
  assert.equal(timeReadout().endsWith('/ 00:02.0'), true);
  assert.equal($(modal(), '[role="alert"]'), null);
  assert.equal(frames.pending(), 1, 'playback started');
  assert.equal(modalButton('Pause').disabled, false);
});

test('playback advances with the clock at the chosen speed, pauses, resumes and finishes', async () => {
  const frames = fakeFrames();
  api = mockApi(routes());
  await mountView();
  await openReplay('bob');
  frames.step(1000);
  await flush(1);
  assert.match(timeReadout(), /^00:01\.\d \/ 00:02\.0$/);

  modalButton('Pause').click();
  await flush(1);
  assert.equal(frames.pending(), 0, 'pausing cancels the animation frame');
  assert.ok(modalButton('Play'));

  $(modal(), '.speed-select').value = '2';
  $(modal(), '.speed-select').dispatchEvent(new Event('change', { bubbles: true }));
  modalButton('Play').click();
  await flush(1);
  frames.step(500);
  await flush(1);
  assert.match(timeReadout(), /^00:02\.0 \/ 00:02\.0$/, 'clamped to the end');
  assert.equal(frames.pending(), 0, 'playback stops at the end');
  assert.ok(modalButton('Play'));
});

test('Restart rewinds and plays again; the scrubber seeks and is clamped', async () => {
  const frames = fakeFrames();
  api = mockApi(routes());
  await mountView();
  await openReplay('bob');
  const scrubber = $(modal(), 'input[type="range"]');
  assert.equal(scrubber.max, '2');
  scrubber.value = '1.5';
  scrubber.dispatchEvent(new Event('input', { bubbles: true }));
  await flush(1);
  assert.match(timeReadout(), /^00:01\.5/);
  scrubber.value = '0.5';
  scrubber.dispatchEvent(new Event('input', { bubbles: true }));
  await flush(1);
  assert.match(timeReadout(), /^00:00\.5/, 'seeking backwards works');

  modalButton('Restart').click();
  await flush(1);
  assert.match(timeReadout(), /^00:00\.0/);
  assert.equal(frames.pending(), 1);
});

test('the recording is written to a read-only terminal sized from the header; seeking back resets it; closing disposes it', async () => {
  const frames = fakeFrames();
  api = mockApi(routes());
  await mountView();
  await openReplay('bob');
  const [term] = terminals();
  assert.equal(terminals().length, 1);
  assert.equal(term.options.cols, 40);
  assert.equal(term.options.rows, 10);
  assert.equal(term.options.disableStdin, true);
  assert.equal(term.host, $(modal(), '.player-host'));
  assert.deepEqual(term.writes, []);

  frames.step(1000);
  await flush(1);
  assert.deepEqual(term.writes, ['hello\r\n'], 'only events up to the current time are written');
  frames.step(5000);
  await flush(1);
  assert.deepEqual(term.writes, ['hello\r\n', 'world\r\n']);
  assert.deepEqual(term.resizes.at(-1), [50, 12], 'resize events are replayed');

  const scrubber = $(modal(), 'input[type="range"]');
  scrubber.value = '0.5';
  scrubber.dispatchEvent(new Event('input', { bubbles: true }));
  await flush(1);
  assert.equal(term.resets, 1);
  assert.deepEqual(term.writes, ['hello\r\n']);
  assert.deepEqual(term.resizes.at(-1), [40, 10], 'the header size is restored after a rewind');

  $(modal(), '[aria-label="Close replay"]').click();
  await flush(2);
  assert.equal(term.disposed, true);
});

test('opening a second recording disposes the first terminal', async () => {
  fakeFrames();
  api = mockApi(routes());
  await mountView();
  await openReplay('bob');
  $(modal(), '[aria-label="Close replay"]').click();
  await flush(2);
  await openReplay('carol');
  assert.equal(terminals().length, 2);
  assert.equal(terminals()[0].disposed, true);
  assert.equal(terminals()[1].disposed, false);
});

test('a missing recording shows the server message and disables the controls', async () => {
  fakeFrames();
  api = mockApi(routes({ 'GET /api/admin/shell-sessions/:id/cast': { status: 404, body: { error: 'Recording not found' } } }));
  await mountView();
  await openReplay('bob');
  assert.equal($(modal(), '[role="alert"]').textContent.trim(), 'Recording not found');
  for (const label of ['Play', 'Restart']) assert.equal(modalButton(label).disabled, true);
  assert.equal($(modal(), 'input[type="range"]').disabled, true);
});

test('403 and network failures while loading the recording fall back to a readable error', async () => {
  fakeFrames();
  api = mockApi(routes({ 'GET /api/admin/shell-sessions/:id/cast': { status: 403, text: 'nope' } }));
  await mountView();
  await openReplay('bob');
  assert.equal($(modal(), '[role="alert"]').textContent.trim(), 'Failed to load shell recording.');
  wrapper.unmount();
  api.restore();
  resetState();

  const originalError = console.error;
  console.error = () => {};
  restores.push(() => { console.error = originalError; });
  api = mockApi(routes({ 'GET /api/admin/shell-sessions/:id/cast': { networkError: true } }));
  await mountView();
  await openReplay('bob');
  assert.equal($(modal(), '[role="alert"]').textContent.trim(), 'Failed to load shell recording.');
});

test('while the recording downloads a loading message is shown and the controls are disabled', async () => {
  fakeFrames();
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/shell-sessions/:id/cast': async () => { await gate.promise; return { text: CAST }; } }));
  await mountView();
  await openReplay('bob');
  assert.match($(modal(), '[role="status"]').textContent, /Loading asciicast recording/);
  assert.equal(modalButton('Restart').disabled, true);
  gate.release();
  await flush(8);
  assert.equal($(modal(), '[role="status"]'), null);
  assert.equal(modalButton('Restart').disabled, false);
});

test('Escape, the close button and a click on the backdrop close the replay and stop playback; focus returns to the opener', async () => {
  const frames = fakeFrames();
  api = mockApi(routes());
  await mountView();
  for (const how of ['escape', 'button', 'backdrop']) {
    const opener = buttonByText(rowFor('bob'), 'Replay');
    opener.focus();
    opener.click();
    await flush(8);
    assert.ok(modal(), how);
    assert.equal(frames.pending(), 1);
    if (how === 'escape') document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    else if (how === 'button') $(modal(), '[aria-label="Close replay"]').click();
    else document.body.querySelector('.replay-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
    await flush(2);
    assert.equal(modal(), null, how);
    assert.equal(frames.pending(), 0, `${how}: animation frame cancelled`);
    assert.equal(document.activeElement, buttonByText(rowFor('bob'), 'Replay'), `${how}: focus returned`);
  }
});

test('Tab stays inside the replay dialog', async () => {
  fakeFrames();
  api = mockApi(routes());
  await mountView();
  await openReplay('bob');
  const items = [...modal().querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled])')];
  items.at(-1).focus();
  const event = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  document.dispatchEvent(event);
  assert.equal(event.defaultPrevented, true);
  assert.equal(document.activeElement, items[0]);
});

test('opening another recording while one is loading shows only the latest', async () => {
  fakeFrames();
  const slow = deferred();
  api = mockApi(routes({
    'GET /api/admin/shell-sessions/:id/cast': async (req) => {
      if (req.path.includes('bbbbbbbbbbbb2222')) {
        await slow.promise;
        return { text: JSON.stringify({ version: 2, width: 10, height: 5 }) + '\n' + JSON.stringify([9, 'o', 'x']) };
      }
      return { text: CAST };
    },
  }));
  await mountView();
  buttonByText(rowFor('bob'), 'Replay').click();
  await flush(2);
  buttonByText(rowFor('carol'), 'Replay').click();
  await flush(8);
  slow.release();
  await flush(8);
  assert.match(modal().textContent, /Replay: cache \(carol\)/);
  assert.match(modal().textContent, /3 events/);
  assert.equal(timeReadout().endsWith('/ 00:02.0'), true, 'the late answer for bob did not replace the recording');
});

test('unmounting during playback cancels the animation frame and removes the dialog', async () => {
  const frames = fakeFrames();
  api = mockApi(routes());
  await mountView();
  await openReplay('bob');
  assert.equal(frames.pending(), 1);
  wrapper.unmount();
  wrapper = null;
  assert.equal(frames.pending(), 0);
  assert.equal(modal(), null);
});

test('unmounting while the list is loading ignores the late answer', async () => {
  const gate = deferred();
  api = mockApi(routes({ 'GET /api/admin/shell-sessions': async () => { await gate.promise; return { body: { items: sessions() } }; } }));
  await mountView();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
});
