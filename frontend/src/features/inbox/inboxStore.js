import { reactive, watch } from 'vue';
import { api } from '../_shared/api.js';
import { createPoller } from './inboxHelpers.js';

// The inbox summary is polled for the sidebar badge and the dashboard widget.
// It is shared state, so every component reads the same numbers and one request
// serves them all. Polling runs only while someone is signed in and the page is
// visible.

export const POLL_INTERVAL_MS = 30_000;

export const inboxState = reactive({
  summary: null, // last good answer of GET /api/attention/summary
  error: '', // why the last refresh failed; the last good summary stays visible
  loaded: false,
  lastUpdated: 0,
});

// A response only counts if nobody signed in or out since it was requested
// (epoch) and no newer request has already been answered (appliedRequest), so
// a slow answer can neither show the previous user's numbers nor overwrite a
// fresher count with an older one.
let epoch = 0;
let latestRequest = 0;
let appliedRequest = 0;

export function resetInboxState() {
  epoch += 1;
  appliedRequest = 0;
  inboxState.summary = null;
  inboxState.error = '';
  inboxState.loaded = false;
  inboxState.lastUpdated = 0;
}

let poller = null;
let onVisibility = null;

export async function refreshSummary() {
  const requestEpoch = epoch;
  const requestId = ++latestRequest;
  const res = await api('/api/attention/summary');
  if (requestEpoch !== epoch || requestId < appliedRequest) return res;
  appliedRequest = requestId;
  if (res.ok && res.data) {
    inboxState.summary = res.data;
    inboxState.error = '';
    inboxState.loaded = true;
    inboxState.lastUpdated = Date.now();
  } else if (res.status === 403 && res.data?.code === 'FORCE_PASSWORD_CHANGE') {
    // signed in, but the first-login password change is still pending: try again later
    inboxState.error = '';
  } else if (res.status === 401 || res.status === 403) {
    // the session ended: stop asking and forget what the last user saw
    stopInboxPolling();
    resetInboxState();
  } else {
    inboxState.error = res.error || 'The inbox could not be refreshed.';
  }
  return res;
}

const pageVisible = () => typeof document === 'undefined' || document.visibilityState !== 'hidden';

export function startInboxPolling() {
  if (poller) return;
  poller = createPoller({ task: refreshSummary, intervalMs: POLL_INTERVAL_MS, isVisible: pageVisible });
  if (typeof document !== 'undefined') {
    onVisibility = () => poller?.visibilityChanged();
    document.addEventListener('visibilitychange', onVisibility);
  }
  poller.start();
}

export function stopInboxPolling() {
  if (poller) poller.stop();
  poller = null;
  if (onVisibility && typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', onVisibility);
  }
  onVisibility = null;
}

export function inboxPolling() {
  return poller !== null && poller.running;
}

// watchSession starts polling while getUserId() returns a user and stops (and
// forgets the last numbers) when it returns null, so a different person signing
// in never sees the previous person's inbox. It returns the watcher's stop handle.
export function watchSession(getUserId) {
  return watch(
    getUserId,
    (userId) => {
      stopInboxPolling();
      resetInboxState();
      if (userId !== null && userId !== undefined) startInboxPolling();
    },
    { immediate: true },
  );
}
