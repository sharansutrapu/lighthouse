<template>
  <div class="page-view animate-fade-in">
    <section class="page-hero">
      <div class="page-hero-body">
        <div class="page-hero-copy">
          <span class="page-hero-eyebrow">Compliance &amp; Governance</span>
          <h1>Access Review</h1>
          <p class="page-hero-sub">
            Effective user permissions, resolved container scope, PAT exposure, and weekly permission drift.
          </p>
        </div>
        <div class="page-hero-actions">
          <button type="button" class="page-btn" :disabled="capturing" @click="captureSnapshot">
            {{ capturing ? 'Saving...' : 'Capture Snapshot' }}
          </button>
          <button type="button" class="page-btn" :disabled="exporting" @click="exportCSV">
            Export CSV
          </button>
          <button type="button" class="page-btn primary" :disabled="loading" @click="loadAll">
            {{ loading ? 'Loading...' : 'Refresh' }}
          </button>
        </div>
      </div>
      <div class="page-hero-mesh" aria-hidden="true"></div>
    </section>

    <div v-if="report.docker_unavailable" class="info-banner">
      Docker daemon is unreachable from this hub/node; resolved container lists may be incomplete.
    </div>

    <div v-if="errorMsg" class="error-box" role="alert">
      {{ errorMsg }}
      <button type="button" class="page-btn" :disabled="loading" @click="loadAll">Try again</button>
    </div>

    <!-- Snapshot Diff Panel -->
    <section class="page-panel diff-panel">
      <div class="diff-header">
        <div>
          <h2>Permission Drift (Snapshot Diff)</h2>
          <p class="muted-xs">Compare current effective access against a stored weekly or manual snapshot.</p>
        </div>
        <div class="diff-controls">
          <select v-model="selectedSnapshot" class="filter-select" aria-label="Baseline snapshot">
            <option value="">Latest snapshot</option>
            <option v-for="s in snapshots" :key="s.id" :value="String(s.id)">
              #{{ s.id }} · {{ formatDate(s.created_at) }} ({{ s.trigger }}, {{ s.user_count }} users)
            </option>
          </select>
          <button type="button" class="page-btn" :disabled="loadingDiff" @click="loadDiff">
            {{ loadingDiff ? 'Comparing...' : 'Compare' }}
          </button>
        </div>
      </div>

      <div v-if="diffError" class="muted-xs" role="alert">{{ diffError }}</div>
      <div v-else-if="!diffResult && !loading && !loadingDiff" class="muted-xs">
        No snapshot has been taken yet. Use “Capture Snapshot” to store the current access as a baseline.
      </div>
      <div v-else-if="diffResult" class="diff-summary">
        <div class="diff-badges">
          <span class="diff-pill">Baseline #{{ diffResult.baseline_snapshot_id }} ({{ formatDate(diffResult.baseline_at) }})</span>
          <span class="diff-pill">Added users: {{ diffStats.added }}</span>
          <span class="diff-pill">Removed users: {{ diffStats.removed }}</span>
          <span class="diff-pill">Changed users: {{ diffStats.changed }}</span>
        </div>

        <div v-if="diffStats.totalChanges === 0" class="no-drift">
          No permission or container visibility changes since baseline snapshot.
        </div>

        <div v-else class="diff-lists">
          <div v-if="diffResult.added_users?.length" class="diff-item">
            <strong>Added:</strong> {{ diffResult.added_users.join(', ') }}
          </div>
          <div v-if="diffResult.removed_users?.length" class="diff-item">
            <strong>Removed:</strong> {{ diffResult.removed_users.join(', ') }}
          </div>
          <div v-for="u in diffResult.changed_users || []" :key="u.user_id" class="diff-user-card">
            <strong>{{ u.username }}</strong>
            <span v-if="u.gained_permissions?.length" class="gain-tag">+perms: {{ u.gained_permissions.join(', ') }}</span>
            <span v-if="u.lost_permissions?.length" class="loss-tag">-perms: {{ u.lost_permissions.join(', ') }}</span>
            <span v-if="u.gained_containers?.length" class="gain-tag">+containers: {{ u.gained_containers.join(', ') }}</span>
            <span v-if="u.lost_containers?.length" class="loss-tag">-containers: {{ u.lost_containers.join(', ') }}</span>
            <span v-if="u.pat_count_delta" class="neutral-tag">PATs: {{ u.pat_count_delta > 0 ? '+' : '' }}{{ u.pat_count_delta }}</span>
          </div>
        </div>
      </div>
    </section>

    <!-- User Access Matrix -->
    <section class="page-panel">
      <div class="table-wrap">
        <table class="premium-table">
          <thead>
            <tr>
              <th scope="col">User</th>
              <th scope="col">Role / Team</th>
              <th scope="col">Effective Actions</th>
              <th scope="col">Patterns &amp; Containers</th>
              <th scope="col">PATs</th>
              <th scope="col">Last Login</th>
            </tr>
          </thead>
          <tbody v-if="report.users.length > 0">
            <template v-for="u in report.users" :key="u.user_id">
              <tr>
                <td>
                  <div class="user-cell">
                    <strong>{{ u.username }}</strong>
                    <span class="muted-xs">{{ u.email }}</span>
                    <span v-if="!u.is_active" class="inactive-badge">Inactive</span>
                  </div>
                </td>
                <td>
                  <span v-if="u.is_admin" class="admin-badge">Admin</span>
                  <span v-else class="staff-badge">Staff</span>
                  <div v-if="u.team_name" class="muted-xs mt-1">Team: {{ u.team_name }}</div>
                </td>
                <td>
                  <div class="action-chips">
                    <span
                      v-for="(allowed, act) in u.effective_actions"
                      :key="act"
                      class="perm-chip"
                      :class="{ enabled: allowed }"
                      :title="allowed ? 'Allowed' : 'Not allowed'"
                    >
                      {{ allowed ? '✓' : '✕' }} {{ act }}
                    </span>
                  </div>
                </td>
                <td>
                  <div class="pattern-list">
                    <code v-for="pat in u.effective_patterns" :key="pat" class="pat-code">{{ pat }}</code>
                  </div>
                  <button
                    type="button"
                    class="expand-btn"
                    :aria-expanded="!!expanded[u.user_id]"
                    @click="toggleExpand(u.user_id)"
                  >
                    {{ expanded[u.user_id] ? 'Hide' : 'Show' }} {{ u.resolved_container_count }} container(s)
                  </button>
                </td>
                <td>
                  <div>{{ u.pat_count }} active</div>
                  <div v-if="u.pat_scopes?.length" class="muted-xs">{{ u.pat_scopes.join(', ') }}</div>
                </td>
                <td>
                  <span class="muted-xs">{{ u.last_login_at ? formatDate(u.last_login_at) : 'Never' }}</span>
                </td>
              </tr>
              <tr v-if="expanded[u.user_id]" class="expanded-row">
                <td colspan="6">
                  <div class="resolved-box">
                    <span v-if="u.resolved_containers.length === 0" class="muted-xs">No matching containers.</span>
                    <span
                      v-for="c in u.resolved_containers"
                      :key="`${c.node_id}:${c.id}`"
                      class="container-tag"
                    >
                      {{ c.name }} <small>({{ c.node_id || 'local' }} · {{ c.state }})</small>
                    </span>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
          <tbody v-else>
            <tr>
              <td colspan="6" class="empty-cell">
                {{ loading ? 'Building access review...' : 'No users found.' }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { apiFetch, getAPIError } from '../../utils/apiFetch.js';
import { showToast } from '../../utils/sharedState.js';
import { summarizeAccessDiff } from './auditHelpers.js';

const report = ref({ users: [], docker_unavailable: false });
const snapshots = ref([]);
const selectedSnapshot = ref('');
const diffResult = ref(null);
const diffError = ref('');
const loading = ref(true);
const loadingDiff = ref(false);
const capturing = ref(false);
const exporting = ref(false);
const errorMsg = ref('');
const expanded = reactive({});
let diffSeq = 0;

const diffStats = computed(() => summarizeAccessDiff(diffResult.value));

function formatDate(ts) {
  const date = ts ? new Date(ts) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : '—';
}

function toggleExpand(userId) {
  expanded[userId] = !expanded[userId];
}

async function fetchReport() {
  const { ok, data, error } = await api('/api/admin/access-review');
  if (!ok) {
    errorMsg.value = error;
    return;
  }
  report.value = {
    users: (data?.users || []).map((u) => ({
      ...u,
      effective_patterns: u.effective_patterns || [],
      resolved_containers: u.resolved_containers || [],
    })),
    docker_unavailable: Boolean(data?.docker_unavailable),
  };
}

async function fetchSnapshots() {
  const { ok, data } = await api('/api/admin/access-review/snapshots');
  if (ok && Array.isArray(data)) {
    snapshots.value = data;
  }
}

async function loadDiff() {
  const mine = ++diffSeq;
  loadingDiff.value = true;
  diffError.value = '';
  const qs = selectedSnapshot.value ? `?since=${encodeURIComponent(selectedSnapshot.value)}` : '';
  const { ok, data, error } = await api(`/api/admin/access-review/diff${qs}`);
  if (mine !== diffSeq) return;
  loadingDiff.value = false;
  if (!ok) {
    diffResult.value = null;
    diffError.value = error;
    return;
  }
  diffResult.value = data;
}

async function captureSnapshot() {
  if (capturing.value) return;
  capturing.value = true;
  const { ok, error } = await api('/api/admin/access-review/snapshots', { method: 'POST' });
  capturing.value = false;
  if (!ok) {
    showToast('Error', error, 'error');
    return;
  }
  showToast('Snapshot saved', 'Captured access review snapshot.', 'success');
  await fetchSnapshots();
  await loadDiff();
}

async function exportCSV() {
  if (exporting.value) return;
  exporting.value = true;
  try {
    const res = await apiFetch('/api/admin/access-review/export?format=csv');
    if (!res.ok) {
      showToast('Error', await getAPIError(res, 'Export failed'), 'error');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'lighthouse-access-review.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast('Exported', 'Access review exported as CSV.', 'success');
  } catch {
    showToast('Error', 'Export failed. The server is unreachable.', 'error');
  } finally {
    exporting.value = false;
  }
}

async function loadAll() {
  loading.value = true;
  errorMsg.value = '';
  await Promise.all([fetchReport(), fetchSnapshots()]);
  loading.value = false;
  if (snapshots.value.length > 0) {
    await loadDiff();
  }
}

onMounted(loadAll);
</script>

<style scoped>
.info-banner {
  margin-bottom: 1rem;
  padding: 0.75rem 1rem;
  border-radius: 12px;
  border: 1px solid rgba(var(--warning-rgb), 0.35);
  background: rgba(var(--warning-rgb), 0.1);
  color: var(--warning);
  font-size: 0.85rem;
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
}

.diff-panel {
  margin-bottom: 1.25rem;
}

.diff-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  flex-wrap: wrap;
  margin-bottom: 0.75rem;
}

.diff-header h2 {
  margin: 0;
  font-size: 1rem;
}

.diff-controls {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  align-items: center;
}

.filter-select {
  max-width: 100%;
  padding: 0.45rem 0.7rem;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font-size: 0.82rem;
}

.diff-badges {
  display: flex;
  gap: 0.5rem;
  flex-wrap: wrap;
  margin-bottom: 0.6rem;
}

.diff-pill {
  padding: 0.25rem 0.6rem;
  border-radius: 999px;
  background: var(--bg-input);
  border: 1px solid var(--border);
  font-size: 0.75rem;
  font-weight: 700;
}

.no-drift {
  font-size: 0.85rem;
  color: var(--success);
  font-weight: 600;
}

.diff-user-card {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  align-items: center;
  padding: 0.5rem 0.75rem;
  border-radius: 10px;
  background: var(--bg-input);
  margin-top: 0.4rem;
  font-size: 0.8rem;
}

.gain-tag {
  color: var(--success);
  font-weight: 700;
}
.loss-tag {
  color: var(--stop);
  font-weight: 700;
}
.neutral-tag {
  color: var(--text-dim);
  font-weight: 700;
}

.table-wrap {
  overflow-x: auto;
}

.user-cell {
  display: flex;
  flex-direction: column;
  gap: 0.15rem;
}

.muted-xs {
  font-size: 0.74rem;
  color: var(--text-mute);
}

.mt-1 {
  margin-top: 0.25rem;
}

.admin-badge,
.staff-badge,
.inactive-badge {
  display: inline-block;
  padding: 0.15rem 0.5rem;
  border-radius: 999px;
  font-size: 0.7rem;
  font-weight: 800;
  width: fit-content;
}

.admin-badge {
  background: rgba(var(--accent-rgb), 0.15);
  color: var(--accent);
}
.staff-badge {
  background: var(--bg-input);
  color: var(--text-dim);
}
.inactive-badge {
  background: rgba(var(--stop-rgb), 0.15);
  color: var(--stop);
}

.action-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem;
  max-width: 320px;
}

.perm-chip {
  padding: 0.12rem 0.4rem;
  border-radius: 6px;
  font-size: 0.68rem;
  font-weight: 700;
  background: var(--bg-input);
  color: var(--text-mute);
  opacity: 0.45;
}
.perm-chip.enabled {
  opacity: 1;
  background: rgba(var(--success-rgb), 0.12);
  color: var(--success);
}

.pattern-list {
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem;
  margin-bottom: 0.35rem;
}

.pat-code {
  font-family: 'JetBrains Mono', monospace;
  font-size: 0.72rem;
  padding: 0.1rem 0.35rem;
  border-radius: 4px;
  background: var(--bg-input);
}

.expand-btn {
  background: none;
  border: 1px solid var(--border);
  color: var(--accent);
  padding: 0.2rem 0.55rem;
  border-radius: 8px;
  font-size: 0.74rem;
  font-weight: 700;
  cursor: pointer;
}

.expanded-row td {
  background: var(--bg-subtle);
}

.resolved-box {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  padding: 0.4rem 0;
}

.container-tag {
  padding: 0.2rem 0.55rem;
  border-radius: 8px;
  background: var(--bg-input);
  border: 1px solid var(--border);
  font-size: 0.76rem;
  font-weight: 600;
}

.empty-cell {
  text-align: center;
  padding: 2rem;
  color: var(--text-mute);
}
</style>
