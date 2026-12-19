import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { reactive, nextTick } from 'vue';
import { createPoller } from '../src/features/inbox/inboxHelpers.js';
import {
  inboxState,
  inboxPolling,
  refreshSummary,
  resetInboxState,
  startInboxPolling,
  stopInboxPolling,
  watchSession,
  POLL_INTERVAL_MS,
} from '../src/features/inbox/inboxStore.js';
import { buildInboxFeature } from '../src/features/inbox/inboxFeature.js';
import { normalizeFeatures, buildRoutes, buildNav, buildSlots, visibleNav, visibleSlots } from '../src/features/nav.js';

// A scheduler we control: timers only fire when the test says so.
function fakeTimers() {
  const timers = [];
  return {
    timers,
    setTimer: (fn, ms) => {
      const timer = { id: timers.length + 1, fn, ms, cleared: false, fired: false };
      timers.push(timer);
      return timer.id;
    },
    clearTimer: (id) => {
      const timer = timers.find((t) => t.id === id);
      if (timer) timer.cleared = true;
    },
    pending: () => timers.filter((t) => !t.cleared && !t.fired),
    async fireNext() {
      const timer = this.pending()[0];
      assert.ok(timer, 'a timer was expected to be pending');
      timer.fired = true;
      await timer.fn();
      await flush();
    },
  };
}

const flush = async () => {
  for (let i = 0; i < 4; i++) await new Promise((resolve) => setImmediate(resolve));
};

// ─── the poller ─────────────────────────────────────────────────────────────

test('polling starts at once, then repeats on the interval', async () => {
  const clock = fakeTimers();
  let runs = 0;
  const poller = createPoller({ task: async () => { runs += 1; }, intervalMs: 30_000, setTimer: clock.setTimer, clearTimer: clock.clearTimer });

  poller.start();
  await flush();
  assert.equal(runs, 1, 'the first refresh does not wait for the interval');
  assert.equal(clock.pending().length, 1);
  assert.equal(clock.pending()[0].ms, 30_000);

  await clock.fireNext();
  assert.equal(runs, 2);
  await clock.fireNext();
  assert.equal(runs, 3);
  assert.equal(clock.pending().length, 1, 'always exactly one timer pending');
});

test('hiding the page stops the polling and showing it again refreshes at once', async () => {
  const clock = fakeTimers();
  let visible = true;
  let runs = 0;
  const poller = createPoller({ task: async () => { runs += 1; }, isVisible: () => visible, setTimer: clock.setTimer, clearTimer: clock.clearTimer });
  poller.start();
  await flush();
  assert.equal(runs, 1);

  visible = false;
  poller.visibilityChanged();
  assert.equal(clock.pending().length, 0, 'no timer while the tab is hidden');
  await flush();
  assert.equal(runs, 1);

  visible = true;
  poller.visibilityChanged();
  await flush();
  assert.equal(runs, 2, 'coming back refreshes without waiting out the interval');
  assert.equal(clock.pending().length, 1);
});

test('a timer that fires while the page is hidden does nothing and does not reschedule', async () => {
  const clock = fakeTimers();
  let visible = true;
  let runs = 0;
  const poller = createPoller({ task: async () => { runs += 1; }, isVisible: () => visible, setTimer: clock.setTimer, clearTimer: clock.clearTimer });
  poller.start();
  await flush();
  const pending = clock.pending()[0];
  visible = false;
  pending.fired = true;
  await pending.fn(); // the browser fired it just before the page was hidden
  await flush();
  assert.equal(runs, 1);
  assert.equal(clock.pending().length, 0);
});

test('starting while the page is hidden waits until it is shown', async () => {
  const clock = fakeTimers();
  let visible = false;
  let runs = 0;
  const poller = createPoller({ task: async () => { runs += 1; }, isVisible: () => visible, setTimer: clock.setTimer, clearTimer: clock.clearTimer });
  poller.start();
  await flush();
  assert.equal(runs, 0);
  assert.equal(clock.timers.length, 0);
  visible = true;
  poller.visibilityChanged();
  await flush();
  assert.equal(runs, 1);
});

test('stopping cancels the timer and nothing runs afterwards', async () => {
  const clock = fakeTimers();
  let runs = 0;
  const poller = createPoller({ task: async () => { runs += 1; }, setTimer: clock.setTimer, clearTimer: clock.clearTimer });
  poller.start();
  await flush();
  poller.stop();
  assert.equal(poller.running, false);
  assert.equal(clock.pending().length, 0);
  poller.visibilityChanged();
  await flush();
  assert.equal(runs, 1);
});

test('a failing refresh does not end the polling', async () => {
  const clock = fakeTimers();
  let runs = 0;
  const poller = createPoller({
    task: async () => {
      runs += 1;
      throw new Error('network down');
    },
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
  });
  poller.start();
  await flush();
  assert.equal(runs, 1);
  assert.equal(clock.pending().length, 1, 'it will try again');
  await clock.fireNext();
  assert.equal(runs, 2);
});

test('refreshes never overlap, even if the page is shown and hidden while one is running', async () => {
  const clock = fakeTimers();
  let visible = true;
  let active = 0;
  let peak = 0;
  let release;
  const poller = createPoller({
    task: () => {
      active += 1;
      peak = Math.max(peak, active);
      return new Promise((resolve) => {
        release = () => {
          active -= 1;
          resolve();
        };
      });
    },
    isVisible: () => visible,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
  });
  poller.start();
  await flush();
  visible = false;
  poller.visibilityChanged();
  visible = true;
  poller.visibilityChanged(); // a refresh is still running: do not start another
  await flush();
  assert.equal(peak, 1);
  release();
  await flush();
  assert.equal(clock.pending().length, 1, 'after it finishes the next one is scheduled');
});

test('starting twice does not run two pollers', async () => {
  const clock = fakeTimers();
  let runs = 0;
  const poller = createPoller({ task: async () => { runs += 1; }, setTimer: clock.setTimer, clearTimer: clock.clearTimer });
  poller.start();
  poller.start();
  await flush();
  assert.equal(runs, 1);
  assert.equal(clock.pending().length, 1);
});

// ─── the shared summary store ───────────────────────────────────────────────

const originalStorage = globalThis.localStorage;
const calls = [];

beforeEach(() => {
  const values = new Map();
  globalThis.localStorage = {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
    removeItem: (key) => values.delete(key),
  };
  calls.length = 0;
  stopInboxPolling();
  resetInboxState();
});

afterEach(() => {
  stopInboxPolling();
  resetInboxState();
  if (originalStorage === undefined) delete globalThis.localStorage;
  else globalThis.localStorage = originalStorage;
});

const answer = (status, body) => Response.json(body, { status });
const goodSummary = { open_total: 3, by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 }, top: [], detectors: [] };

test('the summary is polled every 30 seconds', () => {
  assert.equal(POLL_INTERVAL_MS, 30_000);
});

test('a refresh stores the summary and clears an earlier error', async (context) => {
  context.mock.method(globalThis, 'fetch', async (url) => {
    calls.push(String(url));
    return answer(200, goodSummary);
  });
  inboxState.error = 'old problem';
  const res = await refreshSummary();
  assert.equal(res.ok, true);
  assert.deepEqual(calls, ['/api/attention/summary']);
  assert.deepEqual(inboxState.summary, goodSummary);
  assert.equal(inboxState.loaded, true);
  assert.equal(inboxState.error, '');
  assert.ok(inboxState.lastUpdated > 0);
});

test('a failed refresh keeps the last good numbers and says what went wrong', async (context) => {
  let healthy = true;
  context.mock.method(globalThis, 'fetch', async () => (healthy ? answer(200, goodSummary) : answer(502, { error: 'Bad gateway' })));
  await refreshSummary();
  healthy = false;
  await refreshSummary();
  assert.deepEqual(inboxState.summary, goodSummary, 'the badge must not vanish because one poll failed');
  assert.equal(inboxState.error, 'Bad gateway');
  assert.equal(inboxState.loaded, true);

  context.mock.method(globalThis, 'fetch', async () => { throw new TypeError('network down'); });
  await refreshSummary();
  assert.deepEqual(inboxState.summary, goodSummary);
  assert.equal(inboxState.error, 'The server is unreachable.');
});

test('a slow answer for a user who has since signed out never reaches the next user', async (context) => {
  const pending = [];
  context.mock.method(globalThis, 'fetch', () => new Promise((resolve) => pending.push(resolve)));
  const slow = refreshSummary();
  await flush();
  resetInboxState(); // sign-out or another person signing in
  pending[0](answer(200, goodSummary));
  await slow;
  assert.equal(inboxState.summary, null, 'the previous user\'s numbers must not appear');
  assert.equal(inboxState.loaded, false);
});

test('an older answer that arrives after a newer one does not overwrite it', async (context) => {
  const pending = [];
  context.mock.method(globalThis, 'fetch', () => new Promise((resolve) => pending.push(resolve)));
  const older = refreshSummary();
  const newer = refreshSummary();
  await flush();
  pending[1](answer(200, { ...goodSummary, open_total: 1 }));
  await newer;
  pending[0](answer(200, { ...goodSummary, open_total: 3 }));
  await older;
  assert.equal(inboxState.summary.open_total, 1, 'the fresher count wins');
});

test('a session that has ended stops the polling and forgets the numbers', async (context) => {
  context.mock.method(globalThis, 'fetch', async () => answer(200, goodSummary));
  startInboxPolling();
  await flush();
  assert.equal(inboxPolling(), true);
  assert.equal(inboxState.loaded, true);

  context.mock.method(globalThis, 'fetch', async () => answer(401, { error: 'Authentication required' }));
  await refreshSummary();
  assert.equal(inboxPolling(), false, 'no point asking again without a session');
  assert.equal(inboxState.summary, null, 'the next person must not see these numbers');
  assert.equal(inboxState.loaded, false);

  startInboxPolling();
  context.mock.method(globalThis, 'fetch', async () => answer(403, { error: 'Account is not active' }));
  await refreshSummary();
  assert.equal(inboxPolling(), false);
});

test('a pending first-login password change does not end the polling', async (context) => {
  context.mock.method(globalThis, 'fetch', async () => answer(403, { error: 'Password change required', code: 'FORCE_PASSWORD_CHANGE' }));
  startInboxPolling();
  await flush();
  assert.equal(inboxPolling(), true, 'it keeps trying until the password has been changed');
  assert.equal(inboxState.error, '');
  assert.equal(inboxState.loaded, false);
});

test('polling follows the signed-in user', async (context) => {
  context.mock.method(globalThis, 'fetch', async (url) => {
    calls.push(String(url));
    return answer(200, goodSummary);
  });
  const session = reactive({ userId: null });
  const stop = watchSession(() => session.userId);
  try {
    await flush();
    assert.equal(inboxPolling(), false, 'nobody is signed in');
    assert.equal(calls.length, 0, 'nothing is requested before sign-in');

    session.userId = 7;
    await nextTick();
    await flush();
    assert.equal(inboxPolling(), true);
    assert.equal(calls.length, 1);
    assert.equal(inboxState.summary.open_total, 3);

    session.userId = 8; // someone else signs in on the same tab
    await nextTick();
    assert.equal(inboxState.summary, null, 'the new user starts from a clean slate');
    await flush();
    assert.equal(calls.length, 2);
    assert.equal(inboxState.summary.open_total, 3, 'and gets their own numbers');

    session.userId = null; // sign out
    await nextTick();
    assert.equal(inboxPolling(), false);
    assert.equal(inboxState.summary, null);
  } finally {
    stop();
  }
});

// ─── the feature descriptor ─────────────────────────────────────────────────

const lazyView = () => Promise.resolve({});
const widget = { name: 'NeedsAttentionWidget' };

test('the inbox registers a page, a sidebar entry with a badge, and a dashboard widget', () => {
  const inbox = buildInboxFeature({ loadView: lazyView, widget });
  const features = normalizeFeatures([['inbox', { default: inbox }]]);

  const routes = buildRoutes(features);
  assert.equal(routes.length, 1);
  assert.equal(routes[0].path, '/inbox');
  assert.equal(routes[0].component, lazyView);
  assert.deepEqual(routes[0].meta, { requiresAuth: true, layout: 'main', title: 'Attention Inbox' });
  assert.ok(!routes[0].meta.requiresAdmin, 'every signed-in user may open the inbox; what they see is decided by the server');

  const nav = buildNav(features);
  assert.equal(nav.length, 1);
  assert.equal(nav[0].to, '/inbox');
  assert.equal(nav[0].label, 'Inbox');
  assert.equal(nav[0].section, 'main');
  assert.ok(nav[0].elements.length > 0, 'it brings its own icon');
  assert.deepEqual(visibleNav(nav, 'main', { id: 1, is_admin: false }, {}).map((n) => n.label), ['Inbox'], 'visible to everyone who is signed in');

  const slots = buildSlots(features);
  assert.equal(slots.length, 1);
  assert.equal(slots[0].slot, 'dashboard-top');
  assert.equal(slots[0].component, widget);
  assert.deepEqual(visibleSlots(slots, 'dashboard-top', { id: 1 }, {}).length, 1);
});

test('the sidebar badge follows the polled summary', () => {
  const nav = buildNav(normalizeFeatures([['inbox', { default: buildInboxFeature({ loadView: lazyView, widget }) }]]));
  const badge = nav[0].badge;

  assert.equal(badge({}), null, 'nothing before the first answer');
  inboxState.summary = { open_total: 9, by_severity: { critical: 2, high: 1, medium: 6 } };
  assert.equal(badge({}), '3', 'only critical and high count');
  inboxState.summary = { open_total: 4, by_severity: { critical: 0, high: 0, medium: 4 } };
  assert.equal(badge({}), null, 'lesser items do not light the badge');
  inboxState.summary = { open_total: 500, by_severity: { critical: 200, high: 300 } };
  assert.equal(badge({}), '99+');
  resetInboxState();
  assert.equal(badge({}), null);
});
