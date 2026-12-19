<template>
  <div
    class="logs-container-layout"
    :class="{ 'sidebar-collapsed': isSidebarHidden }"
  >
    <!-- RESOURCES SIDEBAR -->
    <aside class="resources-sidebar glass">
      <div class="sidebar-top-nav">
        <!-- Mobile Header Row -->
        <div class="mobile-header-row show-mobile">
          <router-link to="/dashboard" class="back-nav-link-mobile">
            <svg
              viewBox="0 0 24 24"
              width="16"
              height="16"
              fill="none"
              stroke="currentColor"
              stroke-width="3"
            >
              <polyline points="15 18 9 12 15 6"></polyline>
            </svg>
            <span>Dashboard</span>
          </router-link>

          <button
            class="minimal-close-btn-glass"
            aria-label="Close sidebar"
            @click="isSidebarHidden = true"
          >
            <svg
              viewBox="0 0 24 24"
              width="20"
              height="20"
              fill="none"
              stroke="currentColor"
              stroke-width="2.5"
            >
              <line x1="18" y1="6" x2="6" y2="18"></line>
              <line x1="6" y1="6" x2="18" y2="18"></line>
            </svg>
          </button>
        </div>

        <!-- Desktop Header Row -->
        <div class="desktop-header-row hide-mobile" style="margin-bottom: 1rem;">
          <router-link to="/dashboard" class="back-nav-link">
            <svg
              viewBox="0 0 24 24"
              width="16"
              height="16"
              fill="none"
              stroke="currentColor"
              stroke-width="3"
            >
              <polyline points="15 18 9 12 15 6"></polyline>
            </svg>
            <span>Dashboard</span>
          </router-link>
        </div>
      </div>

      <div class="sidebar-header">
        <span class="label-caps">Log Resources</span>
        <div class="sidebar-controls">
          <!-- Theme Toggle -->
          <button
            class="mini-icon-btn"
            @click="toggleTheme"
            data-tooltip="Toggle Theme"
            aria-label="Toggle theme"
          >
            <svg
              v-if="sharedState.theme === 'dark'"
              viewBox="0 0 24 24"
              width="12"
              height="12"
              fill="none"
              stroke="currentColor"
              stroke-width="3"
            >
              <circle cx="12" cy="12" r="5"></circle>
              <line x1="12" y1="1" x2="12" y2="3"></line>
              <line x1="12" y1="21" x2="12" y2="23"></line>
              <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line>
              <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line>
              <line x1="1" y1="12" x2="3" y2="12"></line>
              <line x1="21" y1="12" x2="23" y2="12"></line>
              <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line>
              <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>
            </svg>
            <svg
              v-else
              viewBox="0 0 24 24"
              width="12"
              height="12"
              fill="none"
              stroke="currentColor"
              stroke-width="3"
            >
              <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>
            </svg>
          </button>

          <!-- Collapse Toggle -->
          <button
            class="mini-icon-btn"
            @click="isSidebarHidden = true"
            data-tooltip="Collapse Sidebar"
            aria-label="Collapse sidebar"
          >
            <svg
              viewBox="0 0 24 24"
              width="12"
              height="12"
              fill="none"
              stroke="currentColor"
              stroke-width="3"
            >
              <polyline points="15 18 9 12 15 6"></polyline>
            </svg>
          </button>

          <!-- Split View Toggle (Hide on mobile) -->
          <button
            class="mini-icon-btn hide-mobile"
            :class="{ 'active-toggle': splitView }"
            @click="toggleSplitView"
            :aria-pressed="splitView"
            aria-label="Toggle split view"
            :data-tooltip="
              splitView ? 'Disable Split View' : 'Enable Split View'
            "
          >
            <svg
              viewBox="0 0 24 24"
              width="12"
              height="12"
              fill="none"
              stroke="currentColor"
              stroke-width="3"
            >
              <rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect>
              <line x1="12" y1="3" x2="12" y2="21"></line>
            </svg>
          </button>
        </div>
      </div>
      <div class="resource-search" style="padding: 0 1rem 1rem 1rem;">
        <div class="search-box glass" style="width: 100%; border-radius: 8px; border: 1px solid var(--border); padding: 0.5rem 0.75rem; display: flex; align-items: center; gap: 0.5rem; background: var(--bg-input);">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" style="color: var(--text-mute);">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            v-model="searchQuery"
            type="text"
            aria-label="Search containers"
            placeholder="Search containers..."
            style="background: transparent; border: none; outline: none; width: 100%; color: var(--text-main); font-size: 0.8rem;"
          />
        </div>
      </div>

      <div class="resource-list">
        <div
          v-for="c in filteredContainers"
          :key="`${c.node_id || sharedState.localNodeId || 'local'}:${c.id}`"
          class="resource-card group"
          :class="{ active: isVisible(c.id), unavailable: c.capabilities?.logs === false }"
          role="button"
          tabindex="0"
          :aria-pressed="isVisible(c.id)"
          :aria-label="`Stream logs for ${c.name}`"
          @click="toggleStream(c)"
          @keydown.enter.self.prevent="toggleStream(c)"
          @keydown.space.self.prevent="toggleStream(c)"
          @mouseenter="startLiveStats(c)"
          @mouseleave="stopLiveStats"
          @focus="startLiveStats(c)"
          @blur="stopLiveStats"
        >
          <!-- Status dot indicator -->
          <div class="card-status-dot" :class="c.state"></div>
          <div class="card-info">
            <span class="card-name">
              {{ c.name }}
              <span v-if="c.is_platform" class="platform-badge" style="font-size: 0.6rem; padding: 0.1rem 0.3rem; margin-left: 0.3rem;">⚡ PLATFORM</span>
            </span>
            <span class="card-image-tag">{{ c.image }}</span>
            <span v-if="sharedState.deploymentMode === 'hub'" class="node-tag">{{ c.node_id || sharedState.localNodeId }}</span>
          </div>

          <!-- Stats Peek (Only for running) -->
          <div v-if="c.state === 'running' && c.capabilities?.stats !== false" class="stats-peek-inline">
            <div class="peek-stat">
              <span
                class="p-value"
                :class="{ 'text-live': activeLiveId === c.id }"
              >
                {{
                  (activeLiveId === c.id ? liveStats.cpu : c.cpu)?.toFixed(2) ||
                  "0.00"
                }}%
              </span>
            </div>
            <div class="peek-stat">
              <span
                class="p-value"
                :class="{ 'text-live': activeLiveId === c.id }"
              >
                {{
                  formatBytes(
                    activeLiveId === c.id ? liveStats.memory : c.memory,
                  )
                }}
              </span>
            </div>
          </div>
          <span v-else-if="c.capabilities?.logs === false" class="remote-unavailable">Summary only</span>
          <span v-else-if="c.capabilities?.stats === false" class="remote-unavailable">Remote stream</span>
        </div>
        <div v-if="filteredContainers.length === 0" class="empty-search-msg">
          <p class="text-mute">No containers found</p>
        </div>
      </div>
    </aside>

    <!-- Mobile Overlay -->
    <div
      v-if="!isSidebarHidden"
      class="mobile-sidebar-overlay show-mobile"
      @click="isSidebarHidden = true"
    ></div>

    <!-- FIXED TRIGGER (Always accessible to reopen sidebar) -->
    <button
      v-if="isSidebarHidden"
      class="fixed-open-trigger glass shadow-xl"
      aria-label="Open resources sidebar"
      @click="isSidebarHidden = false"
    >
      <svg
        viewBox="0 0 24 24"
        width="16"
        height="16"
        fill="none"
        stroke="currentColor"
        stroke-width="3"
      >
        <polyline points="9 18 15 12 9 6"></polyline>
      </svg>
    </button>

    <!-- MAIN VIEWPORT -->
    <main class="logs-main-content">
      <div
        v-if="displayContainers.length > 0"
        class="logs-grid"
        :class="gridClass"
      >
        <LogViewer
          v-for="c in displayContainers"
          :key="c.id"
          :container="c"
          showClose
          @close="removeStream(c.id)"
          @stats="handleViewerStats"
        />
      </div>

      <!-- PREMIUM HERO EMPTY STATE -->
      <div v-else class="empty-state-wrapper animate-fade-in">
        <div class="observability-hero">
          <div class="hero-visual">
            <div class="radar-scan">
              <div class="circle c1"></div>
              <div class="circle c2"></div>
              <div class="circle c3"></div>
              <svg
                viewBox="0 0 24 24"
                class="hero-icon"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <polyline points="4 17 10 11 4 5"></polyline>
                <line x1="12" y1="19" x2="20" y2="19"></line>
              </svg>
            </div>
          </div>
          <div class="hero-text">
            <h2 class="display-title">Ready for Insight?</h2>
            <p class="subtitle">
              Select a resource from the sidebar to launch a real-time log
              stream. Toggle split-view to monitor up to two containers
              simultaneously.
            </p>
            <div class="hero-actions" v-if="isSidebarHidden">
              <button
                @click="isSidebarHidden = false"
                class="premium-btn primary"
              >
                <svg
                  viewBox="0 0 24 24"
                  width="18"
                  height="18"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="3"
                >
                  <path d="M9 18l6-6-6-6"></path>
                </svg>
                Open Resources
              </button>
            </div>
          </div>
        </div>
      </div>
    </main>
  </div>
</template>

<script setup>
// Live log-streaming page: a sidebar lists all containers; selecting one (or
// two, in split view) opens a real-time LogViewer WebSocket stream for it.
// Selection and split-view state are round-tripped through the URL query
// string (?c=id1,id2&split=true) so a log view can be bookmarked/shared.
import { ref, reactive, computed, onMounted, onUnmounted, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { sharedState, showToast, toggleTheme } from "../utils/sharedState";
import { apiFetch } from "../utils/apiFetch";
import LogViewer from "../components/LogViewer.vue";

const route = useRoute();
const router = useRouter();

const formatBytes = (bytes) => {
  if (!bytes || bytes <= 0 || isNaN(bytes)) return "0B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.max(Math.floor(Math.log(bytes) / Math.log(k)), 0), sizes.length - 1);
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + sizes[i];
};

const containers = ref([]);
const searchQuery = ref("");

// Live Stats on Hover Logic
const activeLiveId = ref(null);
const expandedStates = reactive({});
const liveStats = ref({ cpu: 0, memory: 0 });
let liveInterval = null;

// handleViewerStats receives a stats push from the active LogViewer instance
// (only applied if it matches the currently hovered/live container).
const handleViewerStats = (data) => {
  if (data.id === activeLiveId.value) {
    liveStats.value = { cpu: data.cpu, memory: data.memory };
  }
};

// startLiveStats begins polling one container's stats every 6s, for the
// sidebar's hover-to-preview CPU/memory display.
const startLiveStats = (container) => {
  if (container.capabilities?.stats === false) return;
  activeLiveId.value = container.id;
  fetchStatsNow(container.id);
  if (liveInterval) clearInterval(liveInterval);
  liveInterval = setInterval(() => fetchStatsNow(container.id), 6000);
};

// stopLiveStats halts the sidebar hover-preview polling.
const stopLiveStats = () => {
  activeLiveId.value = null;
  if (liveInterval) clearInterval(liveInterval);
  liveInterval = null;
};

const fetchStatsNow = async (id) => {
  try {
    const res = await apiFetch(`/api/containers/${encodeURIComponent(id)}/stats-now`);
    if (res.ok) {
      const data = await res.json();
      // Ignore a late answer for a container that is no longer hovered.
      if (activeLiveId.value === id) liveStats.value = { cpu: data.cpu, memory: data.memory };
    }
  } catch (err) {
    // The sidebar preview is best-effort; the next poll retries.
  }
};

const filteredContainers = computed(() => {
  let list = containers.value;
  if (searchQuery.value) {
    const q = searchQuery.value.toLowerCase();
    list = list.filter(
      (c) => (c.name || "").toLowerCase().includes(q) || (c.image || "").toLowerCase().includes(q),
    );
  }
  return [...list].sort((a, b) => {
    if (a.is_platform && !b.is_platform) return -1;
    if (!a.is_platform && b.is_platform) return 1;
    return (a.name || "").localeCompare(b.name || "");
  });
});
const selectedIds = ref([]);
const isSidebarHidden = ref(window.innerWidth < 1024);
const splitView = ref(route.query.split === "true");

// syncStateFromUrl reads the `c` (container ids) and `split` query params
// into local state — called on mount and whenever the URL changes externally.
const syncStateFromUrl = () => {
  const urlParam = Array.isArray(route.query.c) ? route.query.c.join(",") : route.query.c;
  if (!urlParam) {
    selectedIds.value = [];
    return;
  }
  const urlIds = urlParam.split(",").filter(Boolean);
  selectedIds.value = urlIds.filter((id) => {
    const exact = containers.value.find((container) => container.id === id);
    if (exact) return exact.capabilities?.logs !== false;
    if (id.length < 12) return false;
    const matches = containers.value.filter((container) => container.id.startsWith(id));
    return matches.length === 1 && matches[0].capabilities?.logs !== false;
  });
  splitView.value = route.query.split === "true";
};

// Ensure we match containers even if short IDs are provided in the URL
// displayContainers resolves selectedIds (which may be short/prefix IDs from
// the URL) to full container objects, capped at 2 in split view or 1 otherwise.
const displayContainers = computed(() => {
  if (containers.value.length === 0) return [];

  const ordered = selectedIds.value
    .map((id) => {
      // Try exact match first
      let match = containers.value.find((c) => c.id === id);
      // Accept a Docker ID prefix only when it identifies exactly one row.
      if (!match && id.length >= 12) {
        const matches = containers.value.filter((c) => c.id.startsWith(id));
        match = matches.length === 1 ? matches[0] : null;
      }
      return match;
    })
    .filter((container) => container?.capabilities?.logs !== false);

  return splitView.value
    ? ordered.slice(-2)
    : [ordered[ordered.length - 1]].filter(Boolean);
});

const isVisible = (id) => displayContainers.value.some((c) => c.id === id);
const gridClass = computed(() =>
  displayContainers.value.length > 1 ? "grid-dual" : "grid-single",
);

// fetchContainers loads the container list for the sidebar, then re-applies
// any pending URL-based selection now that containers are available.
let fetchSeq = 0;
const fetchContainers = async () => {
  const seq = ++fetchSeq;
  try {
    const res = await apiFetch("/api/containers");
    if (res.ok) {
      const data = await res.json();
      if (seq !== fetchSeq) return;
      containers.value = Array.isArray(data) ? data : [];
      syncStateFromUrl();
    }
  } catch (err) {
    // Keep the last known list; the next heartbeat retries.
  }
};

// updateUrl writes the current selection/split-view state back into the URL
// query string, keeping it shareable/bookmarkable.
const updateUrl = () => {
  const query = { ...route.query };

  if (selectedIds.value.length > 0) {
    query.c = selectedIds.value.join(",");
  } else {
    delete query.c;
  }

  if (splitView.value) {
    query.split = "true";
  } else {
    delete query.split;
  }

  router.replace({ query });
};

const toggleSplitView = () => {
  splitView.value = !splitView.value;
  updateUrl();
};

// toggleStream adds/removes a container from the active selection: in split
// view it's a FIFO queue capped at 2, otherwise selecting replaces the
// current single stream.
const toggleStream = (container) => {
  if (container.capabilities?.logs === false) {
    showToast("Remote workload", `Log streaming from ${container.node_id} is not available yet.`, "info");
    return;
  }
  const id = container.id;
  if (splitView.value) {
    // SPLIT VIEW: FIFO Logic (Max 2)
    if (selectedIds.value.includes(id)) {
      selectedIds.value = selectedIds.value.filter((sid) => sid !== id);
    } else {
      if (selectedIds.value.length >= 2) {
        selectedIds.value.shift();
      }
      selectedIds.value.push(id);
    }
  } else {
    // SINGLE VIEW: Replace selection entirely
    selectedIds.value = selectedIds.value.includes(id) ? [] : [id];
  }
  if (window.innerWidth < 900) {
    isSidebarHidden.value = true;
  }
  updateUrl();
};

// removeStream drops one container from the active selection.
const removeStream = (id) => {
  selectedIds.value = selectedIds.value.filter((sid) => sid !== id);
  updateUrl();
};

let statusInterval = null;

onMounted(() => {
  fetchContainers();
  // Real-time status heartbeat
  statusInterval = setInterval(fetchContainers, 10000);
});

onUnmounted(() => {
  fetchSeq += 1;
  if (statusInterval) clearInterval(statusInterval);
  stopLiveStats();
});

watch(() => route.query, () => {
  if (route.path === "/logs") syncStateFromUrl();
});
</script>

<style scoped>
.logs-container-layout {
  display: flex;
  height: calc(100vh - 80px);
  position: relative;
  overflow: hidden;
  background: var(--bg-main);
}

/* SIDEBAR UI FIXES */
.resources-sidebar {
  width: 380px;
  height: 100%;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  padding: 1.5rem 1.25rem;
  transition: all 0.4s cubic-bezier(0.4, 0, 0.2, 1);
  background: var(--bg-sidebar);
  border-right: 1px solid var(--border);
}

.sidebar-top-nav {
  display: flex;
  flex-direction: column;
  gap: 1.25rem;
}

.sidebar-logo {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  text-decoration: none;
  width: 100%;
}

.logo-img-sidebar {
  width: 36px;
  height: 36px;
  object-fit: contain;
  border-radius: var(--radius-sm);
  background: transparent;
  border: none;
}

.logo-text {
  font-size: 1.2rem;
  font-weight: 950;
  color: var(--text-main);
  letter-spacing: -0.03em;
}

.back-nav-link,
.back-nav-link-mobile {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  padding: 0.45rem 0.75rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-dim);
  font-size: 0.75rem;
  font-weight: 700;
  text-decoration: none;
  transition: all 0.2s;
}

.back-nav-link:hover,
.back-nav-link-mobile:hover {
  color: var(--accent);
  border-color: rgba(var(--accent-rgb), 0.35);
  background: var(--accent-soft);
  transform: none;
}

.sidebar-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 2rem;
}

.label-caps {
  text-transform: uppercase;
  font-size: 0.75rem;
  font-weight: 900;
  color: var(--text-mute);
  letter-spacing: 0.05em;
}

.resource-list {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
  overflow-y: auto;
  padding: 0 0.5rem;
}

.resource-card {
  padding: 0.85rem 1rem;
  border-radius: var(--radius-md);
  display: flex;
  align-items: center;
  gap: 0.85rem;
  border: 1px solid var(--border);
  background: var(--bg-card);
  cursor: pointer;
  transition: border-color 0.2s, background 0.2s, transform 0.2s;
  position: relative;
  overflow: hidden;
  min-width: 0;
  width: 100%;
  flex-shrink: 0;
  box-sizing: border-box;
}

.resource-card.unavailable {
  cursor: not-allowed;
  opacity: 0.72;
}

.node-tag,
.remote-unavailable {
  display: inline-flex;
  width: fit-content;
  margin-top: 0.25rem;
  padding: 0.12rem 0.35rem;
  border: 1px solid var(--border);
  border-radius: 4px;
  color: var(--text-mute);
  font-family: var(--font-mono);
  font-size: 0.58rem;
}

.resource-card:hover {
  border-color: var(--accent);
  transform: translateX(4px);
  background: var(--card-hover);
}

/* Stats Peek Styling */
.stats-peek-inline {
  position: absolute;
  right: 0.75rem;
  top: 50%;
  transform: translateY(-50%) translateX(10px);
  display: flex;
  gap: 0.75rem;
  background: var(--bg-glass);
  backdrop-filter: blur(8px);
  padding: 0.4rem 0.6rem;
  border-radius: 8px;
  border: 1px solid var(--border-light);
  opacity: 0;
  pointer-events: none;
  transition: all 0.2s ease;
  z-index: 10;
}

.resource-card:hover .stats-peek-inline {
  opacity: 1;
  transform: translateY(-50%) translateX(0);
}

.peek-stat {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 2px;
}

.p-label {
  font-size: 0.55rem;
  font-weight: 900;
  color: var(--text-mute);
  text-transform: uppercase;
}

.p-value {
  font-size: 0.7rem;
  font-weight: 800;
  color: var(--accent);
  font-family: var(--font-mono);
  transition: color 0.3s;
}

.text-live {
  color: var(--success) !important;
  text-shadow: 0 0 8px rgba(var(--success-rgb), 0.4);
}

.resource-card.active {
  border-color: var(--accent);
  background: rgba(var(--accent-rgb), 0.05);
}

.card-status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #4b5563;
  flex-shrink: 0;
}

.card-status-dot.running {
  background: var(--success);
  box-shadow: 0 0 10px var(--success);
}

.card-info {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
  box-sizing: border-box;
}

.card-name {
  font-weight: 800;
  font-size: 0.9rem;
  color: var(--text-main);
  white-space: nowrap !important;
  overflow: hidden !important;
  text-overflow: ellipsis !important;
  display: block;
  width: 100%;
  box-sizing: border-box;
}

.card-image-tag {
  font-size: 0.7rem;
  color: var(--text-mute);
  font-family: monospace;
  white-space: nowrap !important;
  overflow: hidden !important;
  text-overflow: ellipsis !important;
  width: 100%;
  display: block;
  line-height: 1.4;
  padding-bottom: 2px;
  box-sizing: border-box;
}

/* SIDEBAR CONTROLS */
.mini-icon-btn {
  background: var(--bg-input);
  border: 1px solid var(--border);
  color: var(--text-mute);
  width: 28px;
  height: 28px;
  border-radius: 8px;
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

.active-toggle {
  background: var(--accent) !important;
  color: white !important;
  border-color: var(--accent) !important;
  box-shadow: 0 4px 14px rgba(var(--accent-rgb), 0.35);
}

.sidebar-collapsed .resources-sidebar {
  width: 0;
  margin-right: -1.5rem;
  opacity: 0;
  pointer-events: none;
}

.fixed-open-trigger {
  position: fixed;
  left: 0;
  top: 50%;
  transform: translateY(-50%);
  width: 24px;
  height: 60px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-left: none;
  border-radius: 0 12px 12px 0;
  z-index: 500;
  display: flex;
  align-items: center;
  justify-content: center;
}

/* GRID */
.logs-main-content {
  flex: 1;
  min-width: 0;
  padding: 2.5rem;
  overflow-y: auto;
}
.logs-grid {
  display: grid;
  gap: 1.5rem;
  height: 100%;
}
.grid-single {
  grid-template-columns: 1fr;
}
.grid-dual {
  grid-template-columns: 1fr 1fr;
}

/* HERO EMPTY STATE */
.empty-state-wrapper {
  display: flex;
  align-items: center;
  justify-content: center;
  height: 100%;
}

.observability-hero {
  text-align: center;
  max-width: 460px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 2.5rem;
}

.hero-visual {
  position: relative;
  width: 120px;
  height: 120px;
  display: flex;
  align-items: center;
  justify-content: center;
}

.radar-scan {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
}

.hero-icon {
  width: 56px;
  height: 56px;
  color: var(--accent);
  z-index: 2;
  filter: drop-shadow(0 0 15px rgba(var(--accent-rgb), 0.4));
}

.circle {
  position: absolute;
  border: 1px solid var(--accent);
  border-radius: 50%;
  opacity: 0;
  animation: radar 4s infinite linear;
}

.c1 {
  width: 60px;
  height: 60px;
  animation-delay: 0s;
}
.c2 {
  width: 60px;
  height: 60px;
  animation-delay: 1.3s;
}
.c3 {
  width: 60px;
  height: 60px;
  animation-delay: 2.6s;
}

@keyframes radar {
  0% {
    transform: scale(1);
    opacity: 0.6;
  }
  100% {
    transform: scale(3);
    opacity: 0;
  }
}

.display-title {
  font-size: 2.2rem;
  font-weight: 950;
  color: var(--text-main);
  letter-spacing: -0.04em;
  margin-bottom: 1rem;
}

.subtitle {
  font-size: 1rem;
  line-height: 1.6;
  color: var(--text-mute);
  font-weight: 500;
  margin-bottom: 2rem;
}

.sidebar-controls {
  display: flex;
  gap: 0.5rem;
}

@media (max-width: 1024px) {
  .logs-container-layout {
    flex-direction: column;
  }

  .resources-sidebar {
    position: fixed;
    left: 0;
    top: 0;
    bottom: 0;
    width: 280px;
    z-index: 10000 !important;
    box-shadow: 20px 0 60px rgba(0, 0, 0, 0.8);
    transform: translateX(0);
    opacity: 1;
    padding: 1.25rem 1rem;
    backdrop-filter: none !important;
    transition: all 0.4s cubic-bezier(0.23, 1, 0.32, 1);
    visibility: visible;
  }

  .sidebar-top-nav {
    margin-bottom: 1.5rem !important;
    display: flex !important;
    flex-direction: column !important;
    gap: 0.75rem !important;
  }

  .mobile-header-row {
    display: flex !important;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    padding-bottom: 0.75rem;
    border-bottom: 1px solid var(--border);
  }

  .sidebar-logo-mobile {
    display: flex;
    align-items: center;
    gap: 0.85rem;
    text-decoration: none;
  }

  .logo-icon-premium {
    width: 36px;
    height: 36px;
    background: var(--accent);
    color: #fff;
    border-radius: 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: 0 0 20px rgba(var(--accent-rgb), 0.35);
  }

  .logo-text-premium {
    font-size: 1.25rem;
    font-weight: 900;
    letter-spacing: -0.03em;
    color: #fff;
  }

  .minimal-close-btn-glass {
    width: 40px;
    height: 40px;
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(255, 255, 255, 0.1);
    border-radius: 10px;
    color: var(--text-mute);
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: all 0.3s cubic-bezier(0.23, 1, 0.32, 1);
  }

  .minimal-close-btn-glass:hover {
    background: rgba(239, 68, 68, 0.15);
    color: var(--error);
    border-color: rgba(239, 68, 68, 0.3);
    transform: rotate(90deg);
  }

  .minimal-close-btn-glass:active {
    transform: scale(0.9);
  }

  .back-nav-link-mobile {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    color: var(--text-main);
    text-decoration: none;
    font-weight: 850;
    font-size: 0.9rem;
    padding: 0.5rem 0.75rem;
    background: rgba(255, 255, 255, 0.05);
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.1);
    transition: all 0.2s;
  }

  .back-nav-link-mobile:hover {
    background: var(--accent-soft);
    color: var(--accent);
    border-color: rgba(var(--accent-rgb), 0.3);
  }

  .sidebar-header {
    margin-bottom: 1rem !important;
  }

  .sidebar-collapsed .resources-sidebar {
    transform: translateX(-100%);
    opacity: 0;
    visibility: hidden;
    pointer-events: none;
  }

  .logs-main-content {
    padding: 1rem;
    height: 100vh;
    z-index: 1;
    position: relative;
  }

  .grid-dual {
    grid-template-columns: 1fr;
    grid-template-rows: 1fr 1fr;
  }

  .display-title {
    font-size: 1.75rem;
  }

  .hide-mobile {
    display: none !important;
  }

  .show-mobile {
    display: flex !important;
  }

  .mobile-close-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 0.75rem;
    padding: 1rem;
    background: rgba(239, 68, 68, 0.08);
    color: #ef4444;
    border: 1px solid rgba(239, 68, 68, 0.15);
    border-radius: 18px;
    font-size: 0.9rem;
    font-weight: 900;
    cursor: pointer;
    margin-top: 0.5rem;
    width: 100%;
    transition: all 0.3s cubic-bezier(0.23, 1, 0.32, 1);
  }

  .mobile-close-btn:hover {
    background: #ef4444;
    color: #fff;
    box-shadow: 0 10px 25px rgba(239, 68, 68, 0.3);
    transform: translateY(-2px);
  }

  .mobile-sidebar-overlay {
    position: fixed;
    inset: 0;
    background: rgba(2, 6, 23, 0.8);
    z-index: 4000;
    animation: fade-in 0.4s ease;
  }
}

.hero-actions {
  justify-items: center;
}

@keyframes fade-in {
  from {
    opacity: 0;
  }
  to {
    opacity: 1;
  }
}

.show-mobile {
  display: none;
}

@media (max-width: 600px) {
  .resources-sidebar {
    width: 100%;
    max-width: none;
  }
}
</style>
