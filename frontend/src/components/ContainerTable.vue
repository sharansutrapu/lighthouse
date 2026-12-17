<template>
  <div class="container-table" :class="{ embedded }">
    <div class="premium-table-container" :class="{ embedded }">
      <table class="premium-table containers-table">
        <thead>
          <tr>
            <th>Container</th>
            <th v-if="isHubMode">Node</th>
            <th>Image</th>
            <th>Created</th>
            <th>Status</th>
            <th>State</th>
            <th class="text-right" v-if="!embedded">Actions</th>
          </tr>
        </thead>
        <tbody v-if="loading">
          <tr>
            <td :colspan="columnCount">
              <div class="table-loading">
                <div class="shimmer"></div>
              </div>
            </td>
          </tr>
        </tbody>
        <tbody v-else-if="displayContainers.length > 0">
          <tr
            v-for="c in displayContainers"
            :key="`${c.node_id || sharedState.localNodeId || 'local'}:${c.id}`"
            class="container-row"
            :class="{
              'is-running': c.state === 'running',
              'is-platform': c.is_platform,
            }"
          >
            <td data-label="Container">
              <div
                class="name-cell clickable"
                @click="openContainer(c)"
              >
                <div class="container-avatar" :class="c.state === 'running' ? 'running' : 'stopped'">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path>
                  </svg>
                </div>
                <div class="name-main">
                  <span class="container-title">
                    {{ c.name }}
                    <span v-if="c.is_platform" class="platform-badge">⚡ PLATFORM</span>
                  </span>
                  <span class="container-id">{{ c.id.substring(0, 12) }}</span>
                  <div
                    v-if="showInlineStats && c.state === 'running' && !c.is_remote"
                    class="inline-stats"
                  >
                    <span class="stat-chip live">
                      CPU {{ c.cpu?.toFixed(1) ?? "0.0" }}%
                    </span>
                    <span class="stat-chip live">
                      {{ formatBytes(c.memory) }}
                    </span>
                  </div>
                  <span v-else-if="showInlineStats && c.is_remote" class="remote-summary">Summary only</span>
                </div>
              </div>
            </td>
            <td v-if="isHubMode" data-label="Node">
              <span :class="['node-badge', { remote: c.is_remote }]">
                {{ c.node_id || sharedState.localNodeId || "local" }}
              </span>
            </td>
            <td data-label="Image">
              <div class="image-cell">
                <span class="image-name">{{ c.image.split(":")[0] }}</span>
                <span class="image-tag">{{ c.image.split(":")[1] || "latest" }}</span>
                <div v-if="rowUpdateBadge(c).visible" class="update-row-meta" @click.stop>
                  <span :class="['update-badge', rowUpdateBadge(c).tone]">
                    {{ rowUpdateBadge(c).label }}
                  </span>
                  <a
                    v-if="rowUpdateBadge(c).releaseNotesUrl"
                    :href="rowUpdateBadge(c).releaseNotesUrl"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="update-notes-link"
                  >
                    Notes ↗
                  </a>
                  <button
                    v-if="!c.is_platform && c.capabilities?.actions !== false && userCanStart(sharedState.currentUser)"
                    type="button"
                    class="update-apply-btn"
                    @click="openUpdateModal(c)"
                  >
                    Update
                  </button>
                </div>
              </div>
            </td>
            <td data-label="Created">
              <span class="date-label">{{ formatDate(c.created) }}</span>
            </td>
            <td data-label="Status">
              <span
                :class="[
                  'uptime-label',
                  c.state === 'running' ? 'is-running' : 'is-stopped',
                ]"
              >
                {{ c.status }}
              </span>
            </td>
            <td data-label="State">
              <div
                :class="[
                  'status-pill',
                  c.state === 'running' ? 'is-running' : 'is-stopped',
                ]"
              >
                <span class="pulse-dot"></span>
                {{ c.state.toUpperCase() }}
              </div>
            </td>
            <td class="text-right" data-label="Actions" v-if="!embedded">
              <div class="action-group justify-end" @click.stop>
                <span v-if="c.capabilities?.actions === false" class="remote-limited" data-tooltip="Remote operations are not available yet">Summary only</span>
                <div class="action-cluster primary-actions">
                  <button
                    v-if="c.capabilities?.actions !== false && userCanStart(sharedState.currentUser) && c.state !== 'running'"
                    @click="triggerConfirm(c.id, 'start')"
                    class="icon-btn start"
                    data-tooltip="Start"
                  >
                  <svg
                    viewBox="0 0 24 24"
                    width="16"
                    height="16"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="3"
                  >
                    <polygon points="5 3 19 12 5 21 5 3"></polygon>
                  </svg>
                </button>
                <button
                  v-if="c.capabilities?.actions !== false && !c.is_platform && userCanStop(sharedState.currentUser) && c.state === 'running'"
                  @click="triggerConfirm(c.id, 'stop')"
                  class="icon-btn stop"
                  data-tooltip="Stop"
                >
                  <svg
                    viewBox="0 0 24 24"
                    width="16"
                    height="16"
                    fill="currentColor"
                    stroke="currentColor"
                    stroke-width="3"
                  >
                    <rect x="6" y="6" width="12" height="12"></rect>
                  </svg>
                </button>
                <button
                  v-if="c.capabilities?.actions !== false && userCanRestart(sharedState.currentUser)"
                  @click="triggerConfirm(c.id, 'restart')"
                  class="icon-btn restart"
                  data-tooltip="Restart"
                >
                  <svg
                    viewBox="0 0 24 24"
                    width="16"
                    height="16"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="3"
                  >
                    <path d="M23 4v6h-6"></path>
                    <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
                  </svg>
                </button>
                </div>
                <div class="action-cluster secondary-actions">
                <button
                  v-if="c.capabilities?.shell !== false && !c.is_platform && userCanShell(sharedState.currentUser) && c.state === 'running'"
                  @click="goToShell(c.id)"
                  class="icon-btn shell"
                  type="button"
                  aria-label="Open container shell"
                  data-tooltip="Open shell"
                >
                  <AppIcon name="terminal" :size="16" :stroke-width="2.25" />
                </button>
                <button
                  v-if="c.capabilities?.logs !== false"
                  @click="goToLogs(c.id)"
                  class="icon-btn logs"
                  data-tooltip="View logs"
                >
                  <svg
                    viewBox="0 0 24 24"
                    width="16"
                    height="16"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <polyline points="4 17 10 11 4 5"></polyline>
                    <line x1="12" y1="19" x2="20" y2="19"></line>
                  </svg>
                </button>
                <button
                  v-if="c.capabilities?.actions !== false && !c.is_platform && userCanDelete(sharedState.currentUser)"
                  @click="triggerConfirm(c.id, 'remove')"
                  class="icon-btn delete"
                  data-tooltip="Delete"
                >
                  <svg
                    viewBox="0 0 24 24"
                    width="16"
                    height="16"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="3"
                  >
                    <polyline points="3 6 5 6 21 6"></polyline>
                    <path
                      d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"
                    ></path>
                  </svg>
                </button>
                </div>
              </div>
            </td>
          </tr>
        </tbody>
        <tbody v-else>
          <tr>
            <td :colspan="columnCount">
              <div class="empty-state-wrapper">
                <div class="empty-state-content">
                  <div class="empty-icon-box">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                      <rect x="2" y="3" width="20" height="14" rx="2" ry="2"></rect>
                      <line x1="8" y1="21" x2="16" y2="21"></line>
                      <line x1="12" y1="17" x2="12" y2="21"></line>
                    </svg>
                  </div>
                  <h4 class="empty-title">{{ emptyTitle }}</h4>
                  <p class="empty-text">
                    {{ emptyMessage }}
                  </p>
                </div>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-if="!loading && displayContainers.length" class="table-footer">
        Showing {{ displayContainers.length }} container{{ displayContainers.length === 1 ? "" : "s" }}
      </div>
    </div>

    <!-- Unified Action Confirmation Modal -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showConfirm" class="modal-overlay">
          <div class="modal-content shadow-2xl">
            <div :class="['modal-icon', actionClass]">
              <svg v-if="pendingAction === 'start'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polygon points="5 3 19 12 5 21 5 3"></polygon></svg>
              <svg v-else-if="pendingAction === 'stop'" viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="2.5"><rect x="6" y="6" width="12" height="12"></rect></svg>
              <svg v-else-if="pendingAction === 'restart'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M23 4v6h-6"></path><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path></svg>
              <svg v-else-if="pendingAction === 'remove'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                <polyline points="3 6 5 6 21 6"></polyline>
                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
              </svg>
            </div>
            <div class="modal-text-center">
              <h3>Confirm Operation</h3>
              <p>Are you sure you want to <strong>{{ pendingAction }}</strong> this container? This may affect active services.</p>
            </div>
            <div class="modal-divider"></div>
            <div class="modal-actions">
              <button @click="showConfirm = false" class="modal-btn cancel">Cancel</button>
              <button @click="executeAction" :class="['modal-btn confirm', actionClass]">Confirm {{ pendingAction }}</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- Global Action Loader -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="isActionLoading" class="modal-overlay" style="z-index: 9999; background: rgba(0,0,0,0.6);">
          <div class="loader-content" style="display: flex; flex-direction: column; align-items: center; gap: 1rem;">
            <div class="spinner" style="width: 48px; height: 48px; border: 4px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin 1s linear infinite;"></div>
            <h3 style="color: white; margin: 0;">Processing Action...</h3>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- Dry-Run Update Confirm Modal -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="updateModal.open" class="modal-overlay" @click.self="updateModal.open = false">
          <div class="modal-content shadow-2xl" style="max-width: 520px; text-align: left;">
            <h3 style="margin: 0 0 0.4rem;">Confirm Image Update: {{ updateModal.container?.name }}</h3>
            <p class="update-modal-sub">{{ updateModal.container?.image }}</p>
            <div v-if="updateModal.loading" class="update-modal-box">Running dry-run preflight check…</div>
            <template v-else>
              <div v-if="updateModal.plan" class="update-modal-box">{{ updateModal.plan }}</div>
              <div v-if="updateModal.error" class="update-modal-box error">{{ updateModal.error }}</div>
              <ul v-if="updateModal.findings.length" class="update-modal-findings">
                <li v-for="(f, idx) in updateModal.findings" :key="idx">
                  <strong>[{{ f.severity }}]</strong> {{ f.message }}
                </li>
              </ul>
            </template>
            <div class="modal-divider"></div>
            <div class="modal-actions">
              <button type="button" @click="updateModal.open = false" class="modal-btn cancel">Cancel</button>
              <button
                v-if="updateModal.canForce && sharedState.currentUser?.is_admin"
                type="button"
                @click="confirmRowUpdate(true)"
                :disabled="updateModal.applying"
                class="modal-btn confirm error"
              >
                Override &amp; Update
              </button>
              <button
                type="button"
                @click="confirmRowUpdate(false)"
                :disabled="updateModal.loading || updateModal.applying"
                class="modal-btn confirm success"
              >
                {{ updateModal.applying ? 'Updating…' : 'Confirm Update' }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>
  </div>
</template>

<script setup>
// Reusable sortable/searchable/filterable container list table, shared by
// the Dashboard and Containers views. All data and actions (start/stop/
// restart/remove/logs/shell) come from the shared useContainers() composable
// — this component only applies its own search/state-filter narrowing on top.
import { computed, reactive } from 'vue';
import { useContainers } from '../composables/useContainers';
import AppIcon from './AppIcon.vue';
import { sharedState, showToast, userCanStart, userCanStop, userCanRestart, userCanDelete, userCanShell } from '../utils/sharedState';
import { api } from '../features/_shared/api.js';
import { updateBadgeMeta } from '../features/updates/updates.js';

const emit = defineEmits(['updated']);

const props = defineProps({
  stateFilter: {
    type: String,
    default: 'all',
  },
  showInlineStats: {
    type: Boolean,
    default: false,
  },
  embedded: {
    type: Boolean,
    default: false,
  },
  searchQuery: {
    type: String,
    default: '',
  },
  nodeFilter: {
    type: String,
    default: 'all',
  },
  updatesByContainer: {
    type: Object,
    default: () => ({}),
  },
});

const {
  containers, loading,
  showConfirm, pendingAction, actionClass, isActionLoading,
  goToLogs, goToShell, goToDetail, triggerConfirm, executeAction, fetchContainers,
  formatBytes, formatDate,
} = useContainers();

const rowUpdate = (c) => {
  const shortId = c.id ? c.id.substring(0, 12) : '';
  return props.updatesByContainer[c.name] || (shortId && props.updatesByContainer[shortId]) || null;
};

const rowUpdateBadge = (c) => updateBadgeMeta(rowUpdate(c));

const updateModal = reactive({
  open: false,
  loading: false,
  applying: false,
  container: null,
  info: null,
  plan: '',
  findings: [],
  error: '',
  canForce: false,
});

const openUpdateModal = async (c) => {
  const info = rowUpdate(c);
  updateModal.open = true;
  updateModal.loading = true;
  updateModal.applying = false;
  updateModal.container = c;
  updateModal.info = info;
  updateModal.plan = '';
  updateModal.findings = [];
  updateModal.error = '';
  updateModal.canForce = false;

  const res = await api('/api/updates/apply', {
    method: 'POST',
    body: { subject: c.name, digest: info?.new_digest || '', dry_run: true },
  });
  updateModal.loading = false;
  const report = res.data;
  if (report?.plan || report?.findings) {
    updateModal.plan = report.plan || '';
    updateModal.findings = report.findings || [];
    updateModal.canForce = report.run?.status === 'blocked' && updateModal.findings.some((f) => f.severity === 'block' && f.overridable);
    if (report.run?.status === 'blocked') {
      updateModal.error = report.run.message || 'Blocked by preflight check.';
    }
  } else if (!res.ok) {
    updateModal.error = res.error;
  }
};

const confirmRowUpdate = async (force) => {
  if (!updateModal.container) return;
  updateModal.applying = true;
  updateModal.error = '';
  const res = await api('/api/updates/apply', {
    method: 'POST',
    body: {
      subject: updateModal.container.name,
      digest: updateModal.info?.new_digest || '',
      dry_run: false,
      force,
    },
  });
  updateModal.applying = false;
  if (res.ok) {
    const st = res.data?.status;
    showToast(
      st === 'rolled_back' ? 'Update rolled back' : 'Container updated',
      res.data?.message || 'Completed.',
      st === 'rolled_back' ? 'warning' : 'success',
    );
    updateModal.open = false;
    await fetchContainers();
    emit('updated');
  } else {
    updateModal.error = res.error;
  }
};

// displayContainers applies this table instance's own search query and
// running/stopped filter on top of the shared container list, with the
// LightHouse platform container always pinned first.
const displayContainers = computed(() => {
  let list = containers.value || [];
  if (props.nodeFilter !== 'all') {
    list = list.filter((container) => container.node_id === props.nodeFilter);
  }
  if (props.searchQuery) {
    const q = props.searchQuery.toLowerCase();
    list = list.filter(c => 
      c.name.toLowerCase().includes(q) || 
      c.image.toLowerCase().includes(q)
    );
  }
  if (props.stateFilter === 'running') {
    list = list.filter((c) => c.state === 'running');
  } else if (props.stateFilter === 'stopped') {
    list = list.filter((c) => c.state !== 'running');
  }
  
  return [...list].sort((a, b) => {
    if (a.is_platform && !b.is_platform) return -1;
    if (!a.is_platform && b.is_platform) return 1;
    return a.name.localeCompare(b.name);
  });
});

const isHubMode = computed(() => sharedState.deploymentMode === 'hub');
const columnCount = computed(() => 5 + (isHubMode.value ? 1 : 0) + (props.embedded ? 0 : 1));
const emptyTitle = computed(() => props.stateFilter === 'stopped' && !props.searchQuery ? 'No anomalies' : 'No containers found');
const emptyMessage = computed(() => props.stateFilter === 'stopped' && !props.searchQuery
  ? 'All visible workloads are currently running.'
  : 'No containers match the active node, state, or search filters.');

const openContainer = (container) => {
  if (container.capabilities?.inspect === false) {
    showToast('Remote workload', `Detailed inspection for ${container.node_id} is not available yet.`, 'info');
    return;
  }
  goToDetail(container.id);
};
</script>

<style>
@keyframes spin {
  to { transform: rotate(360deg); }
}

.update-modal-sub {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  color: var(--text-mute);
  margin: 0 0 0.75rem;
}

.update-modal-box {
  padding: 0.65rem 0.85rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  border-left: 3px solid var(--accent);
  background: var(--bg-subtle);
  font-size: 0.84rem;
  color: var(--text-main);
  margin-bottom: 0.65rem;
}

.update-modal-box.error {
  border-left-color: var(--error);
  color: var(--error);
}

.update-modal-findings {
  margin: 0 0 0.75rem;
  padding-left: 1.1rem;
  font-size: 0.82rem;
  color: var(--text-dim);
}
</style>

<style scoped>
.premium-table-container.embedded {
  background: transparent;
  border: none;
  border-radius: 0;
  box-shadow: none;
}

.containers-table tr.container-row {
  transition: background 0.2s ease;
}

.containers-table tr.container-row td:first-child {
  position: relative;
}

.containers-table tr.container-row:hover td {
  background: var(--card-hover);
}

.containers-table tr.container-row.is-running:hover td:first-child::before {
  content: "";
  position: absolute;
  left: 0;
  top: 8px;
  bottom: 8px;
  width: 3px;
  border-radius: 0 4px 4px 0;
  background: var(--success);
}

.containers-table tr.container-row:not(.is-running):hover td:first-child::before {
  content: "";
  position: absolute;
  left: 0;
  top: 8px;
  bottom: 8px;
  width: 3px;
  border-radius: 0 4px 4px 0;
  background: var(--text-mute);
  opacity: 0.5;
}

.action-group {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 0.45rem;
}

.action-cluster {
  display: flex;
  gap: 0.35rem;
  padding: 0.25rem;
  border-radius: var(--radius-md);
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
}

.secondary-actions {
  background: transparent;
  border-color: transparent;
  padding: 0.25rem 0;
}

.icon-btn {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: var(--bg-input);
  color: var(--text-dim);
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
}

.icon-btn:hover {
  transform: translateY(-1px);
  color: var(--text-main);
  border-color: var(--border);
  box-shadow: 0 4px 10px rgba(0, 0, 0, 0.08);
}

.icon-btn.start:hover {
  color: var(--success);
  border-color: rgba(var(--success-rgb), 0.35);
  background: rgba(var(--success-rgb), 0.08);
}

.icon-btn.stop:hover {
  color: var(--warning);
  border-color: rgba(var(--warning-rgb), 0.35);
  background: rgba(var(--warning-rgb), 0.08);
}

.icon-btn.restart:hover {
  color: var(--accent);
  border-color: rgba(var(--accent-rgb), 0.35);
  background: var(--accent-soft);
}

.icon-btn.logs:hover {
  color: var(--accent);
  border-color: rgba(var(--accent-rgb), 0.35);
  background: var(--accent-soft);
}

.icon-btn.shell:hover,
.icon-btn.shell:focus-visible {
  color: #8b5cf6;
  border-color: rgba(139, 92, 246, 0.4);
  background: rgba(139, 92, 246, 0.1);
  box-shadow: 0 4px 14px rgba(139, 92, 246, 0.15);
}

.icon-btn.delete:hover {
  color: var(--error);
  border-color: rgba(var(--error-rgb), 0.35);
  background: rgba(var(--error-rgb), 0.08);
}

.container-avatar {
  width: 38px;
  height: 38px;
  border-radius: 11px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  border: 1px solid var(--border);
}

.container-avatar svg {
  width: 18px;
  height: 18px;
}

.container-avatar.running {
  background: rgba(var(--success-rgb), 0.1);
  color: var(--success);
  border-color: rgba(var(--success-rgb), 0.2);
}

.container-avatar.stopped {
  background: var(--bg-subtle);
  color: var(--text-mute);
}

.inline-stats {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
  margin-top: 0.35rem;
  animation: stats-in 0.15s ease-out;
}

@keyframes stats-in {
  from {
    opacity: 0;
    transform: translateY(-2px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

.stat-chip {
  font-family: var(--font-mono);
  font-size: 0.62rem;
  font-weight: 700;
  padding: 0.15rem 0.45rem;
  border-radius: 6px;
  background: var(--bg-input);
  border: 1px solid var(--border);
  color: var(--text-dim);
  transition: color 0.2s, border-color 0.2s;
}

.stat-chip.live {
  color: var(--success);
  border-color: rgba(var(--success-rgb), 0.35);
  background: rgba(var(--success-rgb), 0.08);
}

.remote-summary,
.remote-limited,
.node-badge {
  display: inline-flex;
  width: fit-content;
  padding: 0.18rem 0.45rem;
  border: 1px solid var(--border);
  border-radius: 5px;
  background: var(--bg-input);
  color: var(--text-mute);
  font-family: var(--font-mono);
  font-size: 0.62rem;
  font-weight: 700;
}

.node-badge.remote {
  border-color: rgba(var(--accent-rgb), 0.3);
  background: var(--accent-soft);
  color: var(--accent);
}

.name-cell {
  display: flex;
  align-items: flex-start;
  gap: 0.75rem;
  min-width: 0;
}

.name-cell.clickable {
  cursor: pointer;
}

.name-main {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.image-cell {
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
  min-width: 0;
}

.image-name {
  font-size: 0.82rem;
  font-weight: 700;
  color: var(--text-main);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 180px;
}

.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.68rem;
  font-weight: 800;
  letter-spacing: 0.04em;
  padding: 0.35rem 0.7rem;
  border-radius: 999px;
  width: fit-content;
  border: 1px solid transparent;
}

.status-pill.is-running {
  color: var(--success);
  background: rgba(var(--success-rgb), 0.1);
  border-color: rgba(var(--success-rgb), 0.2);
}

.status-pill.is-stopped {
  color: var(--text-mute);
  background: var(--bg-subtle);
  border-color: var(--border-subtle);
}

.pulse-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}

.is-running .pulse-dot {
  background: var(--success);
  box-shadow: 0 0 6px rgba(var(--success-rgb), 0.6);
  animation: pulse-mini 2s infinite;
}

.is-stopped .pulse-dot {
  background: var(--text-mute);
}

.uptime-label.is-stopped {
  color: var(--text-dim) !important;
  border-color: var(--border) !important;
  background: var(--bg-subtle) !important;
}

@keyframes pulse-mini {
  0%, 100% { transform: scale(0.95); opacity: 1; }
  50% { transform: scale(1.08); opacity: 0.75; }
}

.table-footer {
  padding: 0.75rem 1.25rem;
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--text-mute);
  border-top: 1px solid var(--border);
  background: var(--bg-subtle);
}

@media (max-width: 850px) {
  .action-cluster {
    background: transparent;
    border: none;
    padding: 0;
  }

  .action-group {
    flex-wrap: wrap;
    justify-content: flex-start;
  }

  .inline-stats {
    display: none;
  }

  .premium-table thead {
    display: none;
  }

  .premium-table tbody tr {
    display: block;
    padding: 1.15rem;
    margin-bottom: 1rem;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: var(--radius-xl);
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.04);
  }

  .premium-table tbody tr td {
    display: flex;
    flex-direction: column;
    padding: 0.5rem 0;
    border: none;
    text-align: left !important;
    gap: 0.3rem;
  }

  .premium-table tbody tr td::before {
    content: attr(data-label);
    display: block;
    font-size: 0.62rem;
    font-weight: 800;
    color: var(--text-mute);
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }

  .premium-table tbody tr td:first-child::before {
    display: none;
  }
}

.table-loading {
  padding: 2rem 1rem;
}

.table-loading .shimmer {
  min-height: 180px;
  border-radius: var(--radius-lg);
}

.empty-state-wrapper {
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 260px;
}

.empty-state-content {
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
}

.empty-icon-box {
  width: 68px;
  height: 68px;
  background: var(--accent-soft);
  border-radius: 18px;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--accent);
  margin-bottom: 1rem;
  border: 1px solid rgba(var(--accent-rgb), 0.15);
}

.empty-icon-box svg {
  width: 32px;
  height: 32px;
}

.empty-title {
  font-size: 1.05rem;
  font-weight: 800;
  color: var(--text-main);
  margin-bottom: 0.4rem;
}

.empty-text {
  font-size: 0.85rem;
  color: var(--text-mute);
  max-width: 300px;
  line-height: 1.55;
}

.platform-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.2rem;
  font-size: 0.58rem;
  font-weight: 800;
  letter-spacing: 0.04em;
  background: rgba(251, 191, 36, 0.15);
  color: #f59e0b;
  border: 1px solid rgba(251, 191, 36, 0.35);
  padding: 0.12rem 0.4rem;
  border-radius: 4px;
  margin-left: 0.4rem;
  vertical-align: middle;
  text-transform: uppercase;
}

.containers-table tr.container-row.is-platform td:first-child {
  border-left: 3px solid rgba(251, 191, 36, 0.6);
}

.containers-table tr.container-row.is-platform td:first-child .container-avatar {
  border-color: rgba(251, 191, 36, 0.5);
  color: #f59e0b;
}

@media (min-width: 851px) {
  .premium-table.containers-table th:last-child,
  .premium-table.containers-table td:last-child {
    width: 230px;
    min-width: 230px;
    max-width: 230px;
    white-space: nowrap;
  }
}

.update-row-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.35rem;
  margin-top: 0.2rem;
}

.update-badge {
  display: inline-flex;
  align-items: center;
  padding: 0.1rem 0.45rem;
  border-radius: 999px;
  font-size: 0.65rem;
  font-weight: 800;
  border: 1px solid var(--border);
  background: var(--bg-subtle);
  color: var(--text-dim);
}
.update-badge.info { color: var(--accent); border-color: rgba(var(--accent-rgb), 0.35); background: var(--accent-soft); }
.update-badge.success { color: var(--success); border-color: rgba(var(--success-rgb), 0.35); background: rgba(var(--success-rgb), 0.1); }
.update-badge.warning { color: var(--warning); border-color: rgba(var(--warning-rgb), 0.35); background: rgba(var(--warning-rgb), 0.1); }
.update-badge.error { color: var(--error); border-color: rgba(var(--error-rgb), 0.35); background: rgba(var(--error-rgb), 0.1); }

.update-notes-link {
  font-size: 0.68rem;
  font-weight: 700;
  color: var(--accent);
  text-decoration: none;
}
.update-notes-link:hover { text-decoration: underline; }

.update-apply-btn {
  padding: 0.12rem 0.48rem;
  border-radius: 6px;
  border: 1px solid rgba(var(--accent-rgb), 0.4);
  background: var(--accent-soft);
  color: var(--accent);
  font-size: 0.68rem;
  font-weight: 700;
  cursor: pointer;
}
.update-apply-btn:hover {
  background: var(--accent);
  color: #fff;
}
</style>
