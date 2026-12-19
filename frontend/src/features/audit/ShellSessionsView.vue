<template>
  <div class="page-view animate-fade-in">
    <section class="page-hero">
      <div class="page-hero-body">
        <div class="page-hero-copy">
          <span class="page-hero-eyebrow">Compliance &amp; Audit</span>
          <h1>Shell Sessions</h1>
          <p class="page-hero-sub">
            Monitor active container shells, terminate live sessions, and replay asciicast recordings.
          </p>
        </div>
        <div class="page-hero-actions">
          <button type="button" class="page-btn primary" :disabled="loading" @click="fetchSessions">
            {{ loading ? 'Loading...' : 'Refresh' }}
          </button>
        </div>
      </div>
      <div class="page-hero-mesh" aria-hidden="true"></div>
    </section>

    <div v-if="recordInputEnabled" class="warning-banner">
      Keystroke input recording (<code>shell.record_input</code>) is currently enabled. Typed commands and secrets may appear in recordings.
    </div>

    <section class="page-panel">
      <div class="toolbar-row">
        <div class="filter-tabs" role="group" aria-label="Session status filter">
          <button
            v-for="st in ['all', 'active', 'ended', 'terminated']"
            :key="st"
            type="button"
            class="tab-chip"
            :class="{ active: statusFilter === st }"
            @click="setStatus(st)"
          >
            {{ st }}
          </button>
        </div>
        <input
          v-model="userFilter"
          type="text"
          class="filter-input"
          placeholder="Filter by username..."
          aria-label="Filter by username"
          @change="fetchSessions"
        />
      </div>

      <div v-if="errorMsg" class="error-box" role="alert">
        {{ errorMsg }}
        <button type="button" class="btn-secondary-sm" :disabled="loading" @click="fetchSessions">Try again</button>
      </div>

      <div class="table-wrap">
        <table class="premium-table">
          <thead>
            <tr>
              <th scope="col">Started</th>
              <th scope="col">User</th>
              <th scope="col">Container</th>
              <th scope="col">Node</th>
              <th scope="col">Shell</th>
              <th scope="col">Duration / Output</th>
              <th scope="col">Status</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody v-if="sessions.length > 0">
            <tr v-for="s in sessions" :key="s.id">
              <td>
                <div class="mono-sm">{{ formatDate(s.started_at) }}</div>
                <div class="muted-xs mono-sm">{{ s.id.slice(0, 12) }}</div>
              </td>
              <td><strong>{{ s.username }}</strong></td>
              <td><code>{{ s.container_name }}</code></td>
              <td><span class="node-pill">{{ s.node_id || 'local' }}</span></td>
              <td><code>{{ s.shell }}</code></td>
              <td>
                <div>{{ formatDuration(s.duration_ms || 0) || '—' }}</div>
                <div class="muted-xs">
                  {{ formatBytes(s.bytes || 0) }}
                  <span v-if="s.truncated" class="trunc-pill">truncated</span>
                </div>
              </td>
              <td>
                <span :class="['status-pill', `is-${s.status}`]">{{ s.status }}</span>
              </td>
              <td>
                <div class="row-actions">
                  <template v-if="s.status === 'active'">
                    <button
                      v-if="confirmId !== s.id"
                      type="button"
                      class="btn-danger-sm"
                      :aria-label="`Terminate shell session ${s.id.slice(0, 12)}`"
                      @click="confirmId = s.id"
                    >
                      Terminate
                    </button>
                    <template v-else>
                      <button type="button" class="btn-danger-sm" :disabled="terminatingId === s.id" @click="terminateSession(s)">
                        {{ terminatingId === s.id ? 'Stopping...' : 'Confirm' }}
                      </button>
                      <button type="button" class="btn-secondary-sm" :disabled="terminatingId === s.id" @click="confirmId = ''">Cancel</button>
                    </template>
                  </template>
                  <button
                    v-if="(s.recording_size || 0) > 0 || s.status !== 'active'"
                    type="button"
                    class="btn-secondary-sm"
                    @click="openReplay(s)"
                  >
                    Replay
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
          <tbody v-else>
            <tr>
              <td colspan="8" class="empty-cell">
                {{ loading ? 'Loading shell sessions...' : errorMsg ? 'Shell sessions could not be loaded.' : hasFilter ? 'No shell session matches these filters.' : 'No shell sessions recorded yet.' }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- ASCIICAST REPLAY MODAL -->
    <Teleport to="body">
      <div v-if="replaySession" class="replay-overlay" @mousedown.self="closeReplay">
        <div ref="replayDialog" class="replay-modal glass shadow-2xl" role="dialog" aria-modal="true" aria-label="Shell Session Replay" tabindex="-1">
          <div class="replay-header">
            <div>
              <h3>Replay: {{ replaySession.container_name }} ({{ replaySession.username }})</h3>
              <p class="muted-xs">
                Session {{ replaySession.id }} · {{ replaySession.shell }} · {{ parsedCast.events.length }} events
                <span v-if="replaySession.truncated"> · Recording capped at 5 MiB</span>
              </p>
            </div>
            <button type="button" class="close-btn" @click="closeReplay" aria-label="Close replay">×</button>
          </div>

          <div v-if="replayError" class="error-box" role="alert">{{ replayError }}</div>
          <div v-else-if="loadingCast" class="loading-cast" role="status">Loading asciicast recording...</div>

          <div ref="playerHost" class="player-host" />

          <div class="player-controls">
            <button type="button" class="btn-control" @click="togglePlay" :disabled="loadingCast || !!replayError">
              {{ isPlaying ? 'Pause' : 'Play' }}
            </button>
            <button type="button" class="btn-control" @click="restartReplay" :disabled="loadingCast || !!replayError">
              Restart
            </button>

            <input
              type="range"
              min="0"
              :max="Math.max(parsedCast.duration, 0.1)"
              step="0.1"
              :value="currentTime"
              class="scrubber"
              aria-label="Replay timeline"
              :disabled="loadingCast || !!replayError"
              @input="seekTo(Number($event.target.value))"
            />

            <span class="time-readout">
              {{ formatReplayTime(currentTime) }} / {{ formatReplayTime(parsedCast.duration) }}
            </span>

            <select v-model.number="speed" class="speed-select" aria-label="Playback speed">
              <option :value="0.5">0.5x</option>
              <option :value="1">1x</option>
              <option :value="2">2x</option>
              <option :value="4">4x</option>
              <option :value="8">8x</option>
            </select>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<script setup>
import { ref, computed, nextTick, onMounted, onUnmounted } from 'vue';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { api } from '../_shared/api.js';
import { formatDuration } from '../_shared/format.js';
import { apiFetch, getAPIError } from '../../utils/apiFetch.js';
import { showToast } from '../../utils/sharedState.js';
import { useDialogKeys } from '../alerting/dialogFocus.js';
import { parseAsciicast, computeReplayFrameIndex, formatReplayTime } from './auditHelpers.js';

const sessions = ref([]);
const loading = ref(false);
const errorMsg = ref('');
const statusFilter = ref('all');
const userFilter = ref('');
const recordInputEnabled = ref(false);
const terminatingId = ref('');
const confirmId = ref('');
const hasFilter = computed(() => statusFilter.value !== 'all' || userFilter.value.trim() !== '');

// Replay state
const replaySession = ref(null);
const replayDialog = ref(null);
const loadingCast = ref(false);
const replayError = ref('');
const parsedCast = ref({ header: { width: 80, height: 24 }, events: [], duration: 0 });
const currentTime = ref(0);
const isPlaying = ref(false);
const speed = ref(1);
const playerHost = ref(null);

let term = null;
let rafId = null;
let lastTickMs = 0;
let appliedIndex = 0;
let listSeq = 0;
let replaySeq = 0;

function formatDate(ts) {
  const date = ts ? new Date(ts) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : '—';
}

function formatBytes(n) {
  if (!n) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

async function fetchSessions() {
  const mine = ++listSeq;
  loading.value = true;
  errorMsg.value = '';
  const params = new URLSearchParams({ limit: '200' });
  if (statusFilter.value !== 'all') params.set('status', statusFilter.value);
  if (userFilter.value.trim()) params.set('user', userFilter.value.trim());
  const { ok, data, error } = await api(`/api/admin/shell-sessions?${params.toString()}`);
  if (mine !== listSeq) return;
  loading.value = false;
  if (!ok) {
    errorMsg.value = error;
    return;
  }
  sessions.value = data?.items || [];
  recordInputEnabled.value = Boolean(data?.record_input);
}

function setStatus(st) {
  if (statusFilter.value === st) return;
  statusFilter.value = st;
  fetchSessions();
}

async function terminateSession(session) {
  if (terminatingId.value) return;
  terminatingId.value = session.id;
  const { ok, error } = await api(`/api/admin/shell-sessions/${encodeURIComponent(session.id)}/terminate`, {
    method: 'POST',
  });
  terminatingId.value = '';
  confirmId.value = '';
  if (!ok) {
    showToast('Error', error, 'error');
    fetchSessions();
    return;
  }
  showToast('Terminated', `Shell session ${session.id.slice(0, 12)} terminated.`, 'success');
  fetchSessions();
}

function stopLoop() {
  isPlaying.value = false;
  if (rafId !== null) {
    cancelAnimationFrame(rafId);
    rafId = null;
  }
}

function disposePlayer() {
  stopLoop();
  term?.dispose();
  term = null;
  appliedIndex = 0;
  currentTime.value = 0;
}

function applyEventsRange(fromIdx, toIdx) {
  if (!term) return;
  const events = parsedCast.value.events;
  for (let i = fromIdx; i < toIdx; i += 1) {
    const ev = events[i];
    if (ev.code === 'o') {
      term.write(ev.data);
    } else if (ev.code === 'r' && ev.cols && ev.rows) {
      term.resize(ev.cols, ev.rows);
    }
  }
}

function seekTo(targetSec) {
  if (!term) return;
  const clamped = Math.max(0, Math.min(targetSec, parsedCast.value.duration));
  const targetIdx = computeReplayFrameIndex(parsedCast.value.events, clamped);
  if (targetIdx < appliedIndex) {
    term.reset();
    const { width, height } = parsedCast.value.header;
    term.resize(width || 80, height || 24);
    applyEventsRange(0, targetIdx);
  } else if (targetIdx > appliedIndex) {
    applyEventsRange(appliedIndex, targetIdx);
  }
  appliedIndex = targetIdx;
  currentTime.value = clamped;
}

function tickPlayback(nowMs) {
  if (!isPlaying.value) return;
  const dt = (nowMs - lastTickMs) / 1000;
  lastTickMs = nowMs;
  const next = currentTime.value + dt * speed.value;
  seekTo(next);
  if (next >= parsedCast.value.duration) {
    stopLoop();
    return;
  }
  rafId = requestAnimationFrame(tickPlayback);
}

function startPlayback() {
  if (isPlaying.value) return;
  if (currentTime.value >= parsedCast.value.duration) {
    seekTo(0);
  }
  isPlaying.value = true;
  lastTickMs = performance.now();
  rafId = requestAnimationFrame(tickPlayback);
}

function togglePlay() {
  if (isPlaying.value) {
    stopLoop();
  } else {
    startPlayback();
  }
}

function restartReplay() {
  stopLoop();
  seekTo(0);
  startPlayback();
}

async function openReplay(session) {
  disposePlayer();
  const mine = ++replaySeq;
  replaySession.value = session;
  loadingCast.value = true;
  replayError.value = '';
  parsedCast.value = { header: { width: 80, height: 24 }, events: [], duration: 0 };

  try {
    const res = await apiFetch(`/api/admin/shell-sessions/${encodeURIComponent(session.id)}/cast`);
    if (mine !== replaySeq) return;
    if (!res.ok) {
      replayError.value = await getAPIError(res, 'Failed to load shell recording.');
      loadingCast.value = false;
      return;
    }
    const text = await res.text();
    if (mine !== replaySeq) return;
    parsedCast.value = parseAsciicast(text);
    loadingCast.value = false;
    await nextTick();
    if (mine === replaySeq && playerHost.value) {
      term = new Terminal({
        cols: parsedCast.value.header.width || 80,
        rows: parsedCast.value.header.height || 24,
        disableStdin: true,
        cursorBlink: false,
        fontFamily: 'JetBrains Mono, monospace',
        fontSize: 13,
        theme: {
          background: '#070c12',
          foreground: '#34d399',
        },
      });
      term.open(playerHost.value);
      startPlayback();
    }
  } catch (err) {
    if (mine !== replaySeq) return;
    console.error(err);
    replayError.value = 'Failed to load shell recording.';
    loadingCast.value = false;
  }
}

function closeReplay() {
  replaySeq += 1;
  disposePlayer();
  replaySession.value = null;
}

useDialogKeys(computed(() => !!replaySession.value), replayDialog, closeReplay);

onMounted(fetchSessions);
onUnmounted(() => {
  listSeq += 1;
  replaySeq += 1;
  disposePlayer();
});
</script>

<style scoped>
.warning-banner {
  margin-bottom: 1rem;
  padding: 0.75rem 1rem;
  border-radius: 12px;
  border: 1px solid rgba(var(--warning-rgb), 0.35);
  background: rgba(var(--warning-rgb), 0.1);
  color: var(--warning);
  font-size: 0.85rem;
  font-weight: 600;
}

.toolbar-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  flex-wrap: wrap;
  margin-bottom: 1rem;
}

.filter-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}

.tab-chip {
  padding: 0.35rem 0.75rem;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-dim);
  font-size: 0.78rem;
  font-weight: 700;
  text-transform: capitalize;
  cursor: pointer;
}

.tab-chip.active {
  border-color: var(--accent);
  background: rgba(var(--accent-rgb), 0.15);
  color: var(--accent);
}

.filter-input {
  padding: 0.5rem 0.8rem;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font-size: 0.85rem;
}

.table-wrap {
  overflow-x: auto;
}

.mono-sm {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.78rem;
}

.muted-xs {
  font-size: 0.72rem;
  color: var(--text-mute);
}

.node-pill {
  padding: 0.18rem 0.5rem;
  border-radius: 6px;
  background: var(--bg-input);
  border: 1px solid var(--border);
  font-size: 0.75rem;
  font-weight: 700;
}

.trunc-pill {
  margin-left: 0.35rem;
  padding: 0.1rem 0.35rem;
  border-radius: 4px;
  background: rgba(var(--warning-rgb), 0.15);
  color: var(--warning);
  font-size: 0.65rem;
  font-weight: 700;
}

.status-pill {
  padding: 0.2rem 0.55rem;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 800;
  text-transform: uppercase;
}
.status-pill.is-active {
  background: rgba(var(--success-rgb), 0.15);
  color: var(--success);
}
.status-pill.is-ended {
  background: var(--bg-input);
  color: var(--text-dim);
}
.status-pill.is-terminated {
  background: rgba(var(--stop-rgb), 0.15);
  color: var(--stop);
}

.row-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}

.btn-danger-sm,
.btn-secondary-sm {
  padding: 0.35rem 0.65rem;
  border-radius: 8px;
  font-size: 0.76rem;
  font-weight: 700;
  cursor: pointer;
  border: 1px solid transparent;
}

.btn-danger-sm {
  background: rgba(var(--stop-rgb), 0.15);
  color: var(--stop);
  border-color: rgba(var(--stop-rgb), 0.3);
}

.btn-secondary-sm {
  background: var(--bg-input);
  color: var(--text-main);
  border-color: var(--border);
}

.empty-cell {
  text-align: center;
  padding: 2.5rem;
  color: var(--text-mute);
}

.error-box {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 0.75rem;
  margin-bottom: 1rem;
  padding: 0.75rem 1rem;
  border-radius: 10px;
  background: rgba(var(--stop-rgb), 0.1);
  color: var(--stop);
  font-weight: 600;
}

.replay-overlay {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.78);
  backdrop-filter: blur(8px);
  z-index: 1100;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 1rem;
}

.replay-modal {
  width: 100%;
  max-width: 960px;
  max-height: calc(100vh - 2rem);
  overflow-y: auto;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 18px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.replay-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 1rem 1.25rem;
  border-bottom: 1px solid var(--border);
}

.replay-header h3 {
  margin: 0;
  font-size: 1rem;
}

.close-btn {
  background: none;
  border: none;
  color: var(--text-mute);
  font-size: 1.5rem;
  cursor: pointer;
}

.loading-cast {
  padding: 1.5rem;
  text-align: center;
  color: var(--text-mute);
}

.player-host {
  padding: 0.75rem;
  background: #070c12;
  min-height: 360px;
  overflow: auto;
}

.player-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.75rem;
  padding: 0.85rem 1.25rem;
  border-top: 1px solid var(--border);
}

.btn-control {
  padding: 0.4rem 0.8rem;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font-weight: 700;
  cursor: pointer;
}

.btn-control:disabled,
.btn-danger-sm:disabled,
.btn-secondary-sm:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.scrubber {
  flex: 1;
  min-width: 140px;
}

.time-readout {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.8rem;
  color: var(--text-dim);
}

.speed-select {
  padding: 0.35rem 0.6rem;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font-weight: 700;
}
</style>
