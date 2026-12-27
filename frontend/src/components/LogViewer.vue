<template>
  <div
    :class="[
      'log-viewer',
      'glass',
      'animate-fade-in',
      { fullscreen: isFullScreen },
    ]"
    @keydown.esc="isFullScreen = false"
  >
    <div :class="['viewer-header', { 'compact-header': compactHeader }]">
      <div class="header-left">
        <div :class="['status-pulse', `status-${container.state}`]"></div>
        <div class="name-group">
          <span class="c-name">{{ container.name }}</span>
          <span class="c-id">{{ container.id.substring(0, 12) }}</span>
        </div>
        <span :class="['stream-status', `stream-${streamState}`]" role="status">{{ streamLabel }}</span>
      </div>

      <div class="header-right">
        <!-- Live Stats in Header -->
        <div v-if="container.state === 'running' && container.capabilities?.stats !== false" class="header-stats-live">
          <div class="h-stat">
            <span class="h-label">CPU</span>
            <span
              class="h-value"
              :style="{ color: getStatColor(stats.cpu || 0) }"
              >{{ stats.cpu }}%
              <small v-if="stats.assignedCores"
                >/ {{ stats.assignedCores }} Core{{
                  parseFloat(stats.assignedCores) > 1 ? "s" : ""
                }}</small
              ></span
            >
          </div>
          <div class="h-stat">
            <span class="h-label">MEM</span>
            <span class="h-value">{{ stats.memory || "0B / 0B" }}</span>
          </div>
        </div>
        <span v-else-if="container.is_remote" class="remote-stream-badge">Remote stream</span>

        <div class="log-search glass">
          <svg
            viewBox="0 0 24 24"
            width="12"
            height="12"
            stroke="currentColor"
            stroke-width="3"
            fill="none"
          >
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            type="text"
            v-model="logSearchQuery"
            placeholder="Search..."
            aria-label="Search logs"
            class="search-input"
          />
          <button type="button" class="search-flag-btn" :class="{ active: searchRegex }" @click="searchRegex = !searchRegex" title="Regex" aria-label="Regular expression" :aria-pressed="searchRegex ? 'true' : 'false'">.*</button>
          <button type="button" class="search-flag-btn" :class="{ active: searchCase }" @click="searchCase = !searchCase" title="Match Case" aria-label="Match case" :aria-pressed="searchCase ? 'true' : 'false'">Aa</button>
          <button type="button" class="search-flag-btn" :class="{ active: searchWord }" @click="searchWord = !searchWord" title="Whole Word" aria-label="Whole word" :aria-pressed="searchWord ? 'true' : 'false'">\b</button>
          <span v-if="logSearchQuery" class="search-count">{{ matchIndices.length ? `${activeMatchPos + 1}/${matchIndices.length}` : '0' }}</span>
          <button v-if="matchIndices.length" type="button" class="search-flag-btn" @click="jumpMatch(-1)" title="Previous match" aria-label="Previous match">↑</button>
          <button v-if="matchIndices.length" type="button" class="search-flag-btn" @click="jumpMatch(1)" title="Next match" aria-label="Next match">↓</button>
        </div>

        <div class="action-buttons">
          <button
            type="button"
            @click="togglePause"
            class="icon-btn"
            :aria-label="isPaused ? 'Resume stream' : 'Pause stream'"
            :aria-pressed="isPaused ? 'true' : 'false'"
            :class="{ 'is-active': isPaused }"
            :data-tooltip="isPaused ? `Resume (${pausedBuffer.length} buffered)` : 'Pause Stream'"
          >
            {{ isPaused ? '▶' : '⏸' }}
          </button>
          <button
            type="button"
            @click="showTimestamps = !showTimestamps"
            aria-label="Toggle timestamps"
            :aria-pressed="showTimestamps ? 'true' : 'false'"
            class="icon-btn"
            :class="{ 'is-active': showTimestamps }"
            data-tooltip="Toggle Timestamps"
          >
            🕒
          </button>
          <button
            type="button"
            @click="wrapLines = !wrapLines"
            aria-label="Toggle line wrap"
            :aria-pressed="wrapLines ? 'true' : 'false'"
            class="icon-btn"
            :class="{ 'is-active': wrapLines }"
            data-tooltip="Toggle Line Wrap"
          >
            ↩
          </button>
          <button
            type="button"
            @click="isFullScreen = !isFullScreen"
            :aria-label="isFullScreen ? 'Exit full screen' : 'Full screen'"
            class="icon-btn"
            :data-tooltip="isFullScreen ? 'Exit Full Screen' : 'Full Screen'"
          >
            <svg
              v-if="!isFullScreen"
              viewBox="0 0 24 24"
              width="14"
              height="14"
              stroke="currentColor"
              stroke-width="2.5"
              fill="none"
            >
              <path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"></path>
            </svg>
            <svg
              v-else
              viewBox="0 0 24 24"
              width="14"
              height="14"
              stroke="currentColor"
              stroke-width="2.5"
              fill="none"
            >
              <path d="M4 14h6v6M20 10h-6V4M14 10l7-7M10 14l-7 7"></path>
            </svg>
          </button>
          <button
            type="button"
            @click="showDownloadModal = true"
            class="icon-btn"
            aria-label="Download logs"
            data-tooltip="Download Logs"
          >
            <svg
              viewBox="0 0 24 24"
              width="14"
              height="14"
              stroke="currentColor"
              stroke-width="2.5"
              fill="none"
            >
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
              <polyline points="7 10 12 15 17 10"></polyline>
              <line x1="12" y1="15" x2="12" y2="3"></line>
            </svg>
          </button>
          <button type="button" @click="clearLogs" class="icon-btn" aria-label="Clear view" data-tooltip="Clear View">
            <svg
              viewBox="0 0 24 24"
              width="14"
              height="14"
              stroke="currentColor"
              stroke-width="2.5"
              fill="none"
            >
              <polyline points="3 6 5 6 21 6"></polyline>
              <path
                d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"
              ></path>
            </svg>
          </button>
          <button
            v-if="showClose"
            type="button"
            @click="$emit('close')"
            aria-label="Close viewer"
            class="icon-btn stop"
            data-tooltip="Close Viewer"
          >
            <svg
              viewBox="0 0 24 24"
              width="14"
              height="14"
              stroke="currentColor"
              stroke-width="3"
              fill="none"
            >
              <line x1="18" y1="6" x2="6" y2="18"></line>
              <line x1="6" y1="6" x2="18" y2="18"></line>
            </svg>
          </button>
        </div>
      </div>
    </div>

    <div class="viewer-body">
      <!-- Download Modal -->
      <Teleport to="body">
        <Transition name="fade">
          <div v-if="showDownloadModal" class="modal-overlay" role="presentation" @click.self="closeDownloadModal" @keydown="downloadModalA11y.onKeydown">
            <div ref="downloadDialogRef" class="modal-content shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="log-download-title" tabindex="-1">
              <h3 id="log-download-title">Download Logs</h3>
              <p class="text-mute">
                Export buffer for <strong>{{ container.name }}</strong>
              </p>
              <div class="format-grid mt-6">
                <button
                  type="button"
                  @click="downloadLogs('txt')"
                  class="modal-btn secondary"
                >
                  TXT
                </button>
                <button
                  type="button"
                  @click="downloadLogs('json')"
                  class="modal-btn secondary"
                >
                  JSON
                </button>
                <button
                  v-if="container.capabilities?.logs !== false && !container.is_remote"
                  type="button"
                  :disabled="downloadingFull"
                  @click="downloadFullLogs"
                  class="modal-btn confirm full-width mt-2"
                >
                  {{ downloadingFull ? "Preparing download..." : "Full History (.log)" }}
                </button>
              </div>
              <button
                type="button"
                @click="closeDownloadModal"
                class="modal-btn cancel mt-4"
              >
                Close
              </button>
            </div>
          </div>
        </Transition>
      </Teleport>

      <div class="log-toolbar">
        <div class="level-chips">
          <button
            v-for="lvl in ['', 'error', 'warn', 'info', 'debug']"
            :key="lvl || 'all'"
            type="button"
            class="level-chip"
            :class="[lvl ? `chip-${lvl}` : 'chip-all', { active: levelFilter === lvl }]"
            :aria-pressed="levelFilter === lvl ? 'true' : 'false'"
            @click="levelFilter = lvl"
          >
            {{ lvl ? lvl.toUpperCase() : 'ALL' }}
          </button>
        </div>
        <span v-if="searchCompileError" class="text-error" style="font-size: 0.72rem;">{{ searchCompileError }}</span>
      </div>

      <div ref="logContainer" :class="['log-content', { 'log-wrap': wrapLines }]" @scroll="handleScroll">
        <!-- Sentinel for IntersectionObserver -->
        <div
          ref="scrollSentinel"
          class="scroll-sentinel"
          style="height: 50px; width: 100%"
        ></div>

        <!-- Manual Load Trigger -->
        <div v-if="hasMoreHistory" class="history-trigger-container">
          <button
            v-if="!isLoadingHistory"
            type="button"
            @click="fetchHistoricalLogs"
            class="history-btn-manual"
          >
            <svg
              viewBox="0 0 24 24"
              width="16"
              height="16"
              fill="none"
              stroke="currentColor"
              stroke-width="2.5"
            >
              <polyline points="18 15 12 9 6 15"></polyline>
            </svg>
            <span>Load more history ({{ logs.length }} / {{ totalLogs }})</span>
          </button>
          <div v-else class="history-loading-indicator">
            <div class="mini-spinner"></div>
            <span>Fetching history...</span>
          </div>
        </div>
        <div v-else-if="logs.length > 0" class="history-end-msg">
          {{ container.is_remote ? "Remote stream · last 100 lines and live output" : `Beginning of history reached (${totalLogs} logs)` }}
        </div>

        <div
          v-for="(log, i) in displayLogs"
          :key="logLineKey(log, i)"
          :id="`${viewerUid}-L${i + 1}`"
          :class="['log-line', { 'active-match': i === currentMatchDisplayIndex }]"
        >
          <span class="line-num">{{ i + 1 }}</span>
          <span v-if="showTimestamps && splitDockerTimestamp(log).timestamp" class="line-ts">{{ splitDockerTimestamp(log).timestamp }}</span>
          <span class="line-text" @click="toggleJsonLine(i, log)">
            <span v-html="formatLog(log)"></span>
            <pre v-if="expandedJsonIndex === i && tryParseJsonLog(log)" class="json-pretty-box">{{ tryParseJsonLog(log).pretty }}</pre>
          </span>
        </div>
        <div v-if="displayLogs.length === 0" class="log-empty">
          <p class="text-mute">{{ streamState === 'live' ? 'No log output yet.' : streamLabel }}</p>
        </div>
      </div>

      <button
        v-if="!autoScroll"
        type="button"
        @click="scrollToBottom"
        class="resume-scroll-btn glass"
      >
        <svg
          viewBox="0 0 24 24"
          width="14"
          height="14"
          stroke="currentColor"
          stroke-width="3"
          fill="none"
        >
          <polyline points="7 13 12 18 17 13"></polyline>
          <polyline points="7 6 12 11 17 6"></polyline>
        </svg>
        Resume Scroll
      </button>
    </div>
  </div>
</template>

<script setup>
// Real-time log streaming panel: connects to /ws/logs/:id (auto-reconnecting
// every 3s on drop), lazily loads older history when the user scrolls to the
// top (via an IntersectionObserver sentinel), and separately streams live
// CPU/memory stats from /api/containers/:id/stats. Used by both Logs.vue
// (side-by-side streams) and ContainerDetail.vue.
import { ref, onMounted, onUnmounted, nextTick, watch, computed } from "vue";
import { showToast } from "../utils/sharedState";
import { createAuthenticatedWebSocket, splitLogChunk, reconnectDelay } from "../utils/wsAuth";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { useModalA11y } from "./ui/useModalA11y.js";
import {
  compileLogSearch,
  detectLogLevel,
  renderLogLineHtml,
  splitDockerTimestamp,
  stepMatchIndex,
  tryParseJsonLog,
} from "../utils/logsHelpers";

const props = defineProps({
  container: Object,
  showClose: Boolean,
  compactHeader: Boolean,
});

const emit = defineEmits(["close", "stats"]);

const logs = ref([]);
const logSearchQuery = ref("");
const searchRegex = ref(false);
const searchCase = ref(false);
const searchWord = ref(false);
const levelFilter = ref("");
const showTimestamps = ref(false);
const wrapLines = ref(false);
const isPaused = ref(false);
const pausedBuffer = ref([]);
const activeMatchPos = ref(-1);
const expandedJsonIndex = ref(-1);
const logContainer = ref(null);
const scrollSentinel = ref(null);
const autoScroll = ref(true);
const showDownloadModal = ref(false);
const downloadDialogRef = ref(null);
const downloadingFull = ref(false);
const isFullScreen = ref(false);
// Several viewers can share a page (Logs.vue), so line ids must be unique per instance.
const viewerUid = `lv${globalThis.crypto.randomUUID().slice(0, 8)}`;
const stats = ref({ cpu: "0.00", memory: "0B / 0B", memPercent: 0 });
const isLoadingHistory = ref(false);
const hasMoreHistory = ref(true);
const totalLogs = ref(0);
const streamState = ref('connecting');
const streamLabel = computed(() => ({
  connecting: 'Connecting',
  live: 'Live',
  reconnecting: 'Reconnecting',
  closed: 'Stream ended',
  unavailable: 'Stream unavailable',
}[streamState.value]));
let lastFetchedUntil = null;
let socket = null;
let statsController = null;
let observer = null;
let reconnectTimer = null;
let statsReconnectTimer = null;
let reconnectAttempt = 0;
let logRemainder = '';
let replayLines = new Set();
let historyFetchId = 0;
let viewerMounted = false;

const compiledSearch = computed(() =>
  compileLogSearch(logSearchQuery.value, {
    regex: searchRegex.value,
    caseSensitive: searchCase.value,
    wholeWord: searchWord.value,
  }),
);
const searchCompileError = computed(() => compiledSearch.value.error);

const formatLog = (text) => {
  const { body } = splitDockerTimestamp(text);
  return renderLogLineHtml(body, {
    ansi: true,
    searchRegex: compiledSearch.value.regex,
  });
};

const MAX_RENDERED_LOGS = 2000;

const displayLogs = computed(() => {
  let source = logs.value;
  if (levelFilter.value) {
    source = source.filter((l) => detectLogLevel(l) === levelFilter.value);
  }
  const re = compiledSearch.value.regex;
  if (re && logSearchQuery.value.length >= 1) {
    source = source.filter((l) => {
      re.lastIndex = 0;
      return re.test(splitDockerTimestamp(l).body);
    });
  }
  if (source.length > MAX_RENDERED_LOGS) {
    return source.slice(-MAX_RENDERED_LOGS);
  }
  return source;
});

const matchIndices = computed(() => {
  const re = compiledSearch.value.regex;
  if (!re || !logSearchQuery.value) return [];
  const hits = [];
  displayLogs.value.forEach((l, idx) => {
    re.lastIndex = 0;
    if (re.test(splitDockerTimestamp(l).body)) hits.push(idx);
  });
  return hits;
});

const currentMatchDisplayIndex = computed(() => {
  if (activeMatchPos.value < 0 || activeMatchPos.value >= matchIndices.value.length) return -1;
  return matchIndices.value[activeMatchPos.value];
});

const jumpMatch = (dir) => {
  activeMatchPos.value = stepMatchIndex(activeMatchPos.value, matchIndices.value.length, dir);
  const idx = currentMatchDisplayIndex.value;
  if (idx >= 0 && logContainer.value) {
    const el = logContainer.value.querySelector(`#${viewerUid}-L${idx + 1}`);
    el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
};

const togglePause = () => {
  isPaused.value = !isPaused.value;
  if (!isPaused.value && pausedBuffer.value.length > 0) {
    logs.value.push(...pausedBuffer.value);
    pausedBuffer.value = [];
  }
};

const toggleJsonLine = (idx, raw) => {
  if (!tryParseJsonLog(raw)) return;
  expandedJsonIndex.value = expandedJsonIndex.value === idx ? -1 : idx;
};

// logLineKey derives a stable v-for key for a log line without hashing the
// full (potentially huge) string.
const logLineKey = (log, index) =>
  `${index}-${log.length}-${log.slice(0, 24)}-${log.slice(-12)}`;

// scrollToBottom jumps the log pane to its latest line and re-enables auto-scroll.
const scrollToBottom = () => {
  if (logContainer.value) {
    logContainer.value.scrollTop = logContainer.value.scrollHeight;
    autoScroll.value = true;
  }
};

// fetchHistoricalLogs loads up to 100 older lines before the timestamp of the
// currently-earliest visible line ("infinite scroll upward"), de-duplicating
// against already-loaded lines and preserving scroll position afterward.
const fetchHistoricalLogs = async () => {
  if (props.container.is_remote) {
    hasMoreHistory.value = false;
    return;
  }
  if (isLoadingHistory.value || !hasMoreHistory.value) return;

  const earliestLog = logs.value[0];
  if (!earliestLog) return;

  // Extract timestamp from the first log line (flexible for varying precision)
  const tsMatch = earliestLog.match(
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z/,
  );
  if (!tsMatch) return;

  const until = tsMatch[0];

  if (until === lastFetchedUntil) return;

  const fetchId = ++historyFetchId;
  isLoadingHistory.value = true;

  try {
    const res = await apiFetch(
      `/api/containers/${encodeURIComponent(props.container.id)}/logs?tail=100&until=${encodeURIComponent(until)}`,
    );
    if (!res.ok) {
      if (fetchId === historyFetchId) showToast("Logs", await getAPIError(res, "Could not load older log lines."), "error");
    } else {
      lastFetchedUntil = until;
      if (fetchId !== historyFetchId) return;

      const newLogs = await res.json();
      const logsCount = Array.isArray(newLogs) ? newLogs.length : 0;

      if (!Array.isArray(newLogs) || logsCount === 0) {
        hasMoreHistory.value = false;
        return;
      }

      // Filter out duplicates (Until is inclusive)
      const existingLogs = new Set(logs.value.map((l) => l.trim()));
      const filtered = newLogs.filter(
        (nl) => nl && !existingLogs.has(nl.trim()),
      );


      if (filtered.length === 0) {
        hasMoreHistory.value = false;
      } else {
        const container = logContainer.value;
        const oldScrollHeight = container.scrollHeight;

        logs.value = [...filtered, ...logs.value];

        if (newLogs.length < 100) {
          hasMoreHistory.value = false;
        }

        nextTick(() => {
          if (container) {
            container.scrollTop = container.scrollHeight - oldScrollHeight;
          }
        });
      }
    }
  } catch {
    if (fetchId === historyFetchId) showToast("Logs", "Could not reach the server to load older log lines.", "error");
  } finally {
    if (fetchId === historyFetchId) {
      isLoadingHistory.value = false;
    }
  }
};

// handleScroll tracks whether the user is near the bottom, to decide whether
// new incoming log lines should auto-scroll the view.
const handleScroll = () => {
  if (!logContainer.value) return;
  const { scrollTop, scrollHeight, clientHeight } = logContainer.value;

  // Update auto-scroll state based on distance from bottom
  autoScroll.value = scrollHeight - scrollTop - clientHeight < 100;
};

// setupObserver watches the top-of-list sentinel element and triggers
// fetchHistoricalLogs when it scrolls into view.
const setupObserver = () => {
  if (observer) observer.disconnect();

  observer = new IntersectionObserver(
    (entries) => {
      if (entries[0].isIntersecting) {
        if (
          !isLoadingHistory.value &&
          hasMoreHistory.value &&
          logs.value.length > 0
        ) {
          fetchHistoricalLogs();
        }
      }
    },
    {
      root: logContainer.value,
      rootMargin: "200px 0px 0px 0px", // Start loading 200px before reaching top
      threshold: 0,
    },
  );

  if (scrollSentinel.value) {
    observer.observe(scrollSentinel.value);
  }
};

// clearLogs empties the currently displayed buffer (does not affect the
// backend's stored log history).
const clearLogs = () => {
  logs.value = [];
  logRemainder = '';
  replayLines.clear();
};

// getStatColor maps a CPU/memory percentage to a semantic color threshold.
const getStatColor = (val) => {
  const n = parseFloat(val);
  if (n > 80) return "var(--error)";
  if (n > 50) return "var(--warning)";
  return "var(--success)";
};

const formatBytes = (bytes) => {
  if (!bytes || bytes <= 0 || isNaN(bytes)) return "0B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + sizes[i];
};

// downloadLogs saves the currently-buffered (already-fetched) log lines to a
// local .txt or .json file.
const downloadLogs = (format) => {
  const rawLogs = logs.value.map((l) => l.replace(/\x1b\[[0-9;]*m/g, ""));
  let content =
    format === "json" ? JSON.stringify(rawLogs, null, 2) : rawLogs.join("\n");
  const blob = new Blob([content], {
    type: format === "json" ? "application/json" : "text/plain",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${props.container.name}_logs.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  showDownloadModal.value = false;
};

const closeDownloadModal = () => {
  showDownloadModal.value = false;
};
const downloadModalA11y = useModalA11y(showDownloadModal, downloadDialogRef, { onClose: closeDownloadModal });

// downloadFullLogs streams the container's entire log history from the
// backend as a downloaded file, instead of only what's currently buffered client-side.
const downloadFullLogs = async () => {
  if (props.container.is_remote || downloadingFull.value) return;
  downloadingFull.value = true;
  try {
    const res = await apiFetch(
      `/api/containers/${encodeURIComponent(props.container.id)}/logs/download`,
    );
    if (!res.ok) {
      showToast("Download failed", await getAPIError(res, `HTTP ${res.status}`), "error");
      return;
    }
    const blob = await res.blob();
    const a = document.createElement("a");
    const url = URL.createObjectURL(blob);
    a.href = url;
    a.download = `${props.container.name}_full.log`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    showDownloadModal.value = false;
  } catch {
    showToast("Download failed", "Could not reach the server.", "error");
  } finally {
    downloadingFull.value = false;
  }
};
// fetchStats opens Docker's raw streaming stats endpoint and manually
// computes CPU%/memory usage from the cgroups counters (mirroring `docker
// stats`'s own formula), since the API returns raw deltas rather than
// pre-computed percentages. Auto-retries after 5s on any non-abort error.
const fetchStats = async () => {
  if (!viewerMounted || props.container.capabilities?.stats === false || props.container.state !== 'running') return;
  if (statsReconnectTimer) clearTimeout(statsReconnectTimer);
  statsReconnectTimer = null;
  if (statsController) statsController.abort();
  const controller = new AbortController();
  statsController = controller;
  let reader;
  let retry = true;
  try {
    const response = await apiFetch(
      `/api/containers/${encodeURIComponent(props.container.id)}/stats`,
      { signal: controller.signal },
    );
    if (!response.ok || !response.body) {
      retry = response.status !== 401 && response.status !== 403;
      return;
    }
    reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!viewerMounted || statsController !== controller) return;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const data = JSON.parse(line);
          const cpuDelta =
            data.cpu_stats.cpu_usage.total_usage -
            (data.precpu_stats?.cpu_usage?.total_usage || 0);
          const systemDelta =
            data.cpu_stats.system_cpu_usage -
            (data.precpu_stats?.system_cpu_usage || 0);
          
          const onlineCPUs = data.cpu_stats.online_cpus || 1;
          let cpuPercent = 0;
          if (systemDelta > 0 && cpuDelta > 0) {
            cpuPercent = (cpuDelta / systemDelta) * onlineCPUs * 100.0;
          }

          // cgroups v2 uses inactive_file, cgroups v1 uses cache
          const inactiveFile = data.memory_stats.stats?.inactive_file || 0;
          const cacheFile = data.memory_stats.stats?.cache || 0;
          const cacheToSubtract = inactiveFile > 0 ? inactiveFile : cacheFile;
          const used = Math.max(0, data.memory_stats.usage - cacheToSubtract);
          const quota = data.cpu_stats.cpu_quota || 0;
          const period = data.cpu_stats.cpu_period || 100000;
          
          // Priority: 1. HostConfig limit (from props), 2. CFS Quota (from stats), 3. Total Cores
          let assignedCores = props.container.cpu_limit || (quota > 0 ? (quota / period) : onlineCPUs);
          if (typeof assignedCores === 'number') assignedCores = assignedCores.toFixed(1);

          stats.value = {
            cpu: cpuPercent.toFixed(2),
            cores: onlineCPUs,
            assignedCores: assignedCores,
            memory: `${formatBytes(used)} / ${formatBytes(data.memory_stats.limit)}`,
          };
          emit("stats", { 
            id: props.container.id, 
            cpu: parseFloat(cpuPercent.toFixed(2)), 
            memory: used 
          });
        } catch {
          // Skip a malformed or incomplete stats frame.
        }
      }
    }
  } catch (e) {
    retry = e.name !== 'AbortError';
  } finally {
    reader?.releaseLock();
    if (retry && !controller.signal.aborted && viewerMounted && statsController === controller) {
      statsReconnectTimer = setTimeout(fetchStats, 5000);
    }
  }
};

// fetchLogCount loads the total available log-line count, shown in the header.
const fetchLogCount = async () => {
  if (props.container.is_remote) {
    hasMoreHistory.value = false;
    return;
  }
  try {
    const res = await apiFetch(
      `/api/containers/${encodeURIComponent(props.container.id)}/logs/count`,
    );
    if (res.ok) {
      const data = await res.json();
      totalLogs.value = Number(data.total) || 0;
    }
  } catch {
    // The count is informational only.
  }
};

// connect opens (or reopens) the live-tail WebSocket for the current
// container, capping the client-side buffer at 5000 lines and auto-
// reconnecting after 3s if the connection drops unexpectedly.
const appendLogLines = (lines) => {
  const incoming = lines.filter((line) => line && !replayLines.has(line));
  if (isPaused.value) {
    pausedBuffer.value.push(...incoming.slice(-2000));
    if (pausedBuffer.value.length > 2000) pausedBuffer.value.splice(0, pausedBuffer.value.length - 2000);
    return;
  }
  logs.value.push(...incoming.slice(-5000));
  if (logs.value.length > 5000) logs.value.splice(0, logs.value.length - 5000);
  if (autoScroll.value) nextTick(scrollToBottom);
};

const connect = () => {
  if (!viewerMounted) return;
  if (socket) {
    socket.onmessage = null;
    socket.onclose = null;
    socket.close();
    socket = null;
  }
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (props.container.capabilities?.logs === false) {
    streamState.value = 'unavailable';
    return;
  }
  streamState.value = reconnectAttempt > 0 ? 'reconnecting' : 'connecting';
  logRemainder = '';
  replayLines = new Set(logs.value.slice(-200).filter((line) => /^\d{4}-\d{2}-\d{2}T/.test(line)));
  const connection = createAuthenticatedWebSocket(`/ws/logs/${props.container.id}`);
  socket = connection;
  let openedAt = 0;
  connection.onopen = () => {
    if (socket !== connection || !viewerMounted) return;
    openedAt = Date.now();
    streamState.value = 'live';
  };
  connection.onmessage = (event) => {
    if (socket !== connection || !viewerMounted) return;
    const chunk = splitLogChunk(event.data, logRemainder);
    logRemainder = chunk.remainder;
    appendLogLines(chunk.lines);
  };
  connection.onclose = () => {
    if (socket !== connection) return;
    socket = null;
    if (!viewerMounted) return;
    if (logRemainder) appendLogLines([logRemainder]);
    logRemainder = '';
    if (props.container.state !== 'running') {
      streamState.value = 'closed';
      return;
    }
    if (openedAt && Date.now() - openedAt > 10000) reconnectAttempt = 0;
    streamState.value = 'reconnecting';
    reconnectTimer = setTimeout(() => {
      if (viewerMounted && props.container.id) connect();
    }, reconnectDelay(reconnectAttempt++));
  };
};

onMounted(() => {
  viewerMounted = true;
  connect();
  if (props.container.capabilities?.stats !== false) fetchStats();
  if (!props.container.is_remote) fetchLogCount();
  else hasMoreHistory.value = false;
  nextTick(setupObserver);
});
onUnmounted(() => {
  viewerMounted = false;
  historyFetchId++;
  if (statsReconnectTimer) clearTimeout(statsReconnectTimer);
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (socket) {
    socket.onmessage = null;
    socket.onopen = null;
    socket.onclose = null;
    socket.close();
  }
  if (statsController) statsController.abort();
  if (observer) observer.disconnect();
});
watch(
  [() => props.container.node_id, () => props.container.id],
  () => {
    historyFetchId++;
    isLoadingHistory.value = false;
    hasMoreHistory.value = !props.container.is_remote;
    lastFetchedUntil = null;
    logs.value = [];
    totalLogs.value = 0;
    reconnectAttempt = 0;
    if (statsReconnectTimer) clearTimeout(statsReconnectTimer);
    if (statsController) statsController.abort();
    connect();
    if (props.container.capabilities?.stats !== false) fetchStats();
    if (!props.container.is_remote) fetchLogCount();
    else hasMoreHistory.value = false;
  },
);
watch(
  [() => props.container.state, () => props.container.capabilities?.stats],
  () => {
    if (statsReconnectTimer) clearTimeout(statsReconnectTimer);
    if (statsController) statsController.abort();
    fetchStats();
    if (props.container.state === 'running' && streamState.value === 'closed') connect();
  },
);
</script>

<style scoped>
.stream-status {
  flex-shrink: 0;
  font-size: 0.75rem;
  color: var(--text-mute);
}

.stream-live { color: var(--success); }
.stream-connecting, .stream-reconnecting { color: var(--warning); }
.stream-unavailable { color: var(--error); }

.log-viewer {
  display: flex;
  flex-direction: column;
  background: var(--log-bg);
  border-radius: 20px;
  overflow: hidden;
  height: calc(100vh - 140px);
}

.viewer-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0.75rem 1.25rem;
  background: var(--glass-bg);
  border-bottom: 1px solid var(--border);
  backdrop-filter: blur(20px);
}

.remote-stream-badge {
  padding: 0.25rem 0.5rem;
  border: 1px solid rgba(var(--accent-rgb), 0.3);
  border-radius: 5px;
  background: var(--accent-soft);
  color: var(--accent);
  font-family: var(--font-mono);
  font-size: 0.62rem;
  font-weight: 800;
  text-transform: uppercase;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.status-pulse {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}
.status-running {
  background: var(--success);
  box-shadow: 0 0 8px var(--success);
}
.status-exited {
  background: var(--text-mute);
}

.c-name {
  font-size: 0.85rem;
  font-weight: 900;
  color: var(--text-main);
}

.c-id {
  font-size: 0.65rem;
  color: var(--text-mute);
  font-family: var(--font-mono);
  margin-left: 0.5rem;
}

.header-right {
  display: flex;
  align-items: center;
  gap: 1rem;
}

.header-stats-live {
  display: flex;
  gap: 1rem;
  padding-right: 1rem;
  border-right: 1px solid var(--border);
}

.h-stat {
  display: flex;
  flex-direction: column;
}

.h-label {
  font-size: 0.6rem;
  font-weight: 900;
  color: var(--text-mute);
}

.h-value {
  font-size: 0.75rem;
  font-weight: 800;
  font-family: var(--font-mono);
}

.log-search {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.4rem 0.75rem;
  border-radius: 8px;
  background: var(--bg-input);
}

.search-input {
  background: transparent;
  border: none;
  color: var(--text-main);
  font-size: 0.75rem;
  font-weight: 600;
  width: 80px;
  outline: none;
}

.action-buttons {
  display: flex;
  gap: 0.6rem;
}

.icon-btn {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-mute);
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: all 0.2s cubic-bezier(0.23, 1, 0.32, 1);
}

.icon-btn:hover {
  background: var(--bg-card);
  color: var(--text-main);
  border-color: var(--accent);
  transform: translateY(-2px);
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
}

.icon-btn.stop:hover {
  color: var(--error);
  border-color: var(--error);
  box-shadow: 0 4px 12px rgba(239, 68, 68, 0.2);
}

.viewer-body {
  flex: 1;
  position: relative;
  overflow: hidden;
}

.log-content {
  height: 100%;
  overflow-y: auto;
  padding: 1.5rem;
  font-family: "JetBrains Mono", monospace;
  font-size: 0.75rem;
  line-height: 1.6;
  color: var(--text-main);
  position: relative;
}

.scroll-sentinel {
  height: 1px;
  width: 100%;
  position: absolute;
  top: 0;
  pointer-events: none;
}

.log-line {
  display: flex;
  gap: 1.5rem;
  margin-bottom: 0.2rem;
}

.line-num {
  color: var(--text-mute);
  width: 40px;
  text-align: right;
  flex-shrink: 0;
  user-select: none;
  font-size: 0.7rem;
  opacity: 0.5;
}

.line-text {
  flex: 1;
  min-width: 0;
  word-break: break-word;
  white-space: pre-wrap;
}

.history-trigger-container {
  display: flex;
  justify-content: center;
  padding: 1rem 0;
  margin-bottom: 1rem;
  border-bottom: 1px solid var(--border-light);
}

.history-btn-manual {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.6rem 1.2rem;
  background: var(--accent-soft);
  border: 1px solid rgba(var(--accent-rgb), 0.35);
  border-radius: 8px;
  color: var(--text-main);
  font-size: 0.8rem;
  cursor: pointer;
  transition: all 0.2s ease;
}

.history-btn-manual:hover {
  background: var(--accent);
  color: white;
  transform: translateY(-2px);
}

.history-loading-indicator {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--text-mute);
  font-size: 0.8rem;
}

.history-end-msg {
  text-align: center;
  padding: 1rem;
  color: var(--text-mute);
  font-size: 0.8rem;
  font-style: italic;
  opacity: 0.7;
}

.mini-spinner {
  width: 14px;
  height: 14px;
  border: 2px solid rgba(255, 255, 255, 0.1);
  border-top-color: var(--accent);
  border-radius: 50%;
  animation: spin 0.8s linear infinite;
}

@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}

.resume-scroll-btn {
  position: absolute;
  bottom: 1.5rem;
  left: 50%;
  transform: translateX(-50%);
  padding: 0.6rem 1rem;
  border-radius: 10px;
  font-size: 0.75rem;
  font-weight: 800;
  color: #fff;
  background: var(--accent);
  border: none;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 0.5rem;
  box-shadow: 0 8px 20px rgba(0, 0, 0, 0.4);
}

.log-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  height: 100%;
}
.log-viewer.fullscreen {
  position: fixed;
  top: 0;
  left: 0;
  width: 100vw;
  height: 100vh;
  z-index: 4000;
  border-radius: 0;
  background: var(--log-bg);
}

.log-viewer.fullscreen .viewer-body {
  height: calc(100vh - 70px);
}

@media (max-width: 600px) {
  .viewer-header {
    flex-direction: column;
    align-items: flex-start;
    gap: 0.75rem;
    padding: 1rem;
    z-index: 10 !important;
    background: var(--bg-main) !important;
    backdrop-filter: none !important;
  }
  .header-right {
    width: 100%;
    gap: 0.5rem;
    justify-content: space-between;
  }
  .header-stats-live {
    display: none;
  }
  .log-search {
    flex: 1;
    min-width: 0;
  }
  .search-input {
    width: 100%;
  }
  .log-content {
    padding: 1rem;
  }
  .log-line {
    gap: 0.75rem;
  }
  .line-num {
    width: 28px;
    font-size: 0.6rem;
  }
  .line-text {
    font-size: 0.7rem;
  }
  .action-buttons .icon-btn {
    width: 28px;
    height: 28px;
  }
}

@media (max-width: 400px) {
  .log-content {
    padding: 0.75rem;
  }
  .line-num {
    width: 24px;
    font-size: 0.55rem;
  }
  .line-text {
    font-size: 0.65rem;
  }
  .log-line {
    gap: 0.5rem;
  }
}

.log-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  padding: 0.35rem 1rem;
  border-bottom: 1px solid var(--border);
  background: rgba(15, 23, 42, 0.35);
}
.level-chips {
  display: flex;
  gap: 0.35rem;
  flex-wrap: wrap;
}
.level-chip {
  font-size: 0.65rem;
  font-weight: 700;
  padding: 0.15rem 0.45rem;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: transparent;
  color: var(--text-mute);
  cursor: pointer;
}
.level-chip.active {
  border-color: var(--primary);
  color: var(--text-main);
  background: rgba(99, 102, 241, 0.18);
}
.search-flag-btn {
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-mute);
  font-size: 0.68rem;
  font-weight: 700;
  padding: 0.1rem 0.3rem;
  border-radius: 4px;
  cursor: pointer;
}
.search-flag-btn.active {
  color: var(--primary);
  border-color: var(--primary);
  background: rgba(99, 102, 241, 0.15);
}
.search-count {
  font-size: 0.68rem;
  color: var(--text-mute);
  padding: 0 0.25rem;
}
.log-content.log-wrap .line-text {
  white-space: pre-wrap;
  word-break: break-word;
}
.line-ts {
  color: var(--text-mute);
  font-size: 0.72rem;
  margin-right: 0.5rem;
  user-select: none;
}
.log-line.active-match {
  background: rgba(250, 204, 21, 0.12);
}
.log-highlight {
  background: rgba(250, 204, 21, 0.35);
  color: inherit;
  border-radius: 2px;
  padding: 0 1px;
}
.text-error { color: #f87171; }
.text-warning { color: #fbbf24; }
.text-success { color: #34d399; }
.json-pretty-box {
  margin-top: 0.35rem;
  padding: 0.5rem 0.75rem;
  border-radius: 6px;
  background: rgba(0, 0, 0, 0.35);
  border: 1px solid var(--border);
  font-size: 0.74rem;
  overflow-x: auto;
}

.search-flag-btn:focus-visible,
.icon-btn:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}
</style>
