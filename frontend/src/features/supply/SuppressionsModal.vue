<template>
  <Teleport to="body">
    <Transition name="fade">
      <div v-if="open" class="modal-overlay" @click.self="closeModal">
        <div
          ref="dialogRef"
          class="modal-content shadow-2xl sup-modal"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="titleId"
          tabindex="-1"
          @keydown.esc.stop="onEsc"
          @keydown="trapFocus"
        >
          <div class="modal-header sup-header">
            <div>
              <h3 :id="titleId">Suppressions &amp; Threat Intel</h3>
              <p class="sup-subtitle">
                Manage temporary CVE suppressions, import/export OpenVEX documents, and check EPSS/KEV feed freshness.
              </p>
            </div>
            <div class="sup-header-actions">
              <button v-if="canCreate" class="page-btn primary sm" @click="showNewDialog = true">
                New suppression
              </button>
            </div>
          </div>

          <!-- EPSS / CISA KEV Intel status -->
          <section class="sup-intel" :class="`sup-intel-${intelView.tone}`" aria-label="Exploit intelligence feed status">
            <div class="sup-intel-copy">
              <p class="sup-intel-text">{{ intelLoading ? 'Checking exploit intelligence feed…' : intelView.text }}</p>
              <p v-if="intelView.error" class="sup-intel-err">Last feed error: {{ intelView.error }}</p>
            </div>
            <button
              v-if="isAdmin"
              class="page-btn glass sm"
              :disabled="intelRefreshing"
              @click="refreshIntel"
            >
              {{ intelRefreshing ? 'Refreshing…' : 'Refresh feeds' }}
            </button>
          </section>

          <!-- Toolbar: search, scope filter, include expired, OpenVEX -->
          <div class="sup-toolbar">
            <input
              v-model="query"
              type="text"
              class="sup-input sup-search"
              placeholder="Filter by CVE, image, reason or owner…"
              aria-label="Filter suppressions"
            />
            <select v-model="scopeFilter" class="sup-input sup-select" aria-label="Filter by scope">
              <option value="all">All scopes</option>
              <option value="global">Global</option>
              <option value="image">Image</option>
              <option value="team">Team</option>
            </select>
            <label class="sup-check">
              <input v-model="includeExpired" type="checkbox" @change="loadSuppressions" />
              <span>Include expired</span>
            </label>
            <div v-if="isAdmin || canGlobal" class="sup-vex-actions">
              <button class="page-btn glass sm" :disabled="vexExporting" @click="exportVex">
                {{ vexExporting ? 'Exporting…' : 'Export OpenVEX' }}
              </button>
              <select v-model.number="vexDays" class="sup-input sup-vex-days" aria-label="OpenVEX import expiry">
                <option v-for="p in presets" :key="p.days" :value="p.days">VEX: {{ p.label }}</option>
              </select>
              <button class="page-btn glass sm" :disabled="vexImporting" @click="vexInputRef?.click()">
                {{ vexImporting ? 'Importing…' : 'Import OpenVEX' }}
              </button>
              <input
                ref="vexInputRef"
                type="file"
                accept=".json,application/json"
                class="sup-sr-only"
                @change="importVex"
              />
            </div>
          </div>

          <p v-if="vexBanner" class="sup-banner" :class="vexBanner.tone === 'error' ? 'sup-banner-err' : 'sup-banner-ok'" role="status">
            {{ vexBanner.text }}
          </p>

          <!-- List -->
          <div v-if="loading" class="sup-state" role="status">Loading suppressions…</div>
          <div v-else-if="error" class="sup-state sup-err" role="alert">{{ error }}</div>
          <div v-else-if="!filtered.length" class="sup-state">
            {{ suppressions.length ? 'No suppressions match the current filter.' : 'No active suppressions.' }}
          </div>
          <div v-else class="sup-table-wrap">
            <table class="sup-table" aria-label="Vulnerability suppressions">
              <thead>
                <tr>
                  <th scope="col">Vulnerability</th>
                  <th scope="col">Scope &amp; Target</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Owner</th>
                  <th scope="col">Expiry</th>
                  <th scope="col" class="sup-col-act">Action</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="s in filtered" :key="s.id" :class="{ 'sup-row-expired': isSuppressionExpired(s) }">
                  <td class="mono sup-vuln">{{ s.vuln_id }}</td>
                  <td>
                    <span class="badge" :class="scopeBadgeClass(s.scope)">{{ suppressionScopeLabel(s.scope) }}</span>
                    <div class="sup-target mono">{{ suppressionTarget(s) }}</div>
                  </td>
                  <td class="sup-reason">{{ s.reason }}</td>
                  <td>
                    <div>{{ s.owner || s.created_by || '—' }}</div>
                    <div v-if="s.created_by && s.owner && s.created_by !== s.owner" class="sup-muted">
                      by {{ s.created_by }}
                    </div>
                  </td>
                  <td>
                    <span v-if="isSuppressionExpired(s)" class="badge badge-warning">Expired</span>
                    <div :title="s.expires_at ? new Date(s.expires_at).toLocaleString() : ''">
                      {{ expiryLabel(s.expires_at) || '—' }}
                    </div>
                  </td>
                  <td class="sup-col-act">
                    <button
                      v-if="s.can_edit"
                      class="page-btn cancel sm"
                      :disabled="deletingId === s.id"
                      @click="revoke(s)"
                    >
                      {{ deletingId === s.id ? 'Revoking…' : 'Revoke' }}
                    </button>
                    <span v-else class="sup-muted">Read-only</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="modal-actions" style="margin-top: 1.25rem;">
            <button class="modal-btn cancel" @click="closeModal">Close</button>
          </div>
        </div>
      </div>
    </Transition>

    <SuppressDialog
      :open="showNewDialog"
      :is-admin="isAdmin"
      @close="showNewDialog = false"
      @saved="onSuppressionCreated"
    />
  </Teleport>
</template>

<script setup>
import { ref, computed, watch } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { downloadFromApi } from './download.js';
import {
  EXPIRY_PRESETS,
  suppressionTarget,
  suppressionScopeLabel,
  isSuppressionExpired,
  filterSuppressions,
  expiryLabel,
  downloadName,
  parseVexText,
  vexImportSummary,
  intelSummary,
} from './scanLogic.js';
import { useModalFocus } from './useModalFocus.js';
import SuppressDialog from './SuppressDialog.vue';

const props = defineProps({
  open: { type: Boolean, default: false },
  isAdmin: { type: Boolean, default: false },
});
const emit = defineEmits(['close', 'changed']);

const titleId = `sup-modal-${Math.random().toString(36).slice(2, 8)}`;
const dialogRef = ref(null);
const vexInputRef = ref(null);
const showNewDialog = ref(false);
const { trapFocus } = useModalFocus(() => props.open && !showNewDialog.value, dialogRef);

const loading = ref(false);
const error = ref('');
const suppressions = ref([]);
const canCreate = ref(false);
const canGlobal = ref(false);
const query = ref('');
const scopeFilter = ref('all');
const includeExpired = ref(false);
const deletingId = ref(null);

const intelLoading = ref(false);
const intelRefreshing = ref(false);
const intelState = ref(null);
const intelView = computed(() => intelSummary(intelState.value));

const presets = EXPIRY_PRESETS;
const vexDays = ref(90);
const vexExporting = ref(false);
const vexImporting = ref(false);
const vexBanner = ref(null);

const filtered = computed(() =>
  filterSuppressions(suppressions.value, {
    query: query.value,
    scope: scopeFilter.value,
    includeExpired: includeExpired.value,
  }),
);

const scopeBadgeClass = (scope) => {
  switch (String(scope ?? '').toLowerCase()) {
    case 'global':
      return 'badge-error';
    case 'team':
      return 'badge-warning';
    default:
      return 'badge-dim';
  }
};

let loadSeq = 0;

const loadSuppressions = async () => {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  const suffix = includeExpired.value ? '?include_expired=1' : '';
  const res = await api(`/api/scans/suppressions${suffix}`);
  if (seq !== loadSeq) return;
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    suppressions.value = [];
    return;
  }
  suppressions.value = res.data?.suppressions ?? [];
  canCreate.value = Boolean(res.data?.can_create);
  canGlobal.value = Boolean(res.data?.can_global);
};

const loadIntel = async () => {
  intelLoading.value = true;
  const res = await api('/api/scans/intel');
  intelLoading.value = false;
  if (res.ok) {
    intelState.value = res.data;
  }
};

const refreshIntel = async () => {
  if (intelRefreshing.value) return;
  intelRefreshing.value = true;
  const res = await api('/api/scans/intel/refresh', { method: 'POST' });
  intelRefreshing.value = false;
  if (!res.ok) {
    showToast('Feed refresh failed', res.error, res.status === 429 ? 'warning' : 'error');
    return;
  }
  showToast('Exploit feeds refreshed', 'EPSS and CISA KEV caches were updated.', 'success');
  await loadIntel();
  emit('changed');
};

const revoke = async (s) => {
  if (deletingId.value) return;
  deletingId.value = s.id;
  const res = await api(`/api/scans/suppressions/${encodeURIComponent(s.id)}`, { method: 'DELETE' });
  deletingId.value = null;
  if (!res.ok) {
    showToast('Could not revoke', res.error, 'error');
    return;
  }
  showToast('Suppression revoked', `${s.vuln_id} will appear in scan results again.`, 'success');
  await loadSuppressions();
  emit('changed');
};

const exportVex = async () => {
  if (vexExporting.value) return;
  vexExporting.value = true;
  try {
    await downloadFromApi('/api/scans/vex', downloadName('lighthouse', 'openvex.json'));
    showToast('OpenVEX exported', 'Downloaded active suppressions as OpenVEX JSON.', 'success');
  } catch (err) {
    showToast('Export failed', err.message, 'error');
  } finally {
    vexExporting.value = false;
  }
};

const importVex = async (event) => {
  const file = event.target?.files?.[0];
  if (event.target) event.target.value = '';
  if (!file) return;
  vexBanner.value = null;
  const text = await file.text().catch(() => '');
  const check = parseVexText(text, file.size);
  if (!check.ok) {
    vexBanner.value = { tone: 'error', text: check.error };
    return;
  }
  vexImporting.value = true;
  const res = await api(`/api/scans/vex?expires_in_days=${vexDays.value}`, {
    method: 'POST',
    body: check.doc,
  });
  vexImporting.value = false;
  if (!res.ok) {
    vexBanner.value = { tone: 'error', text: res.error };
    return;
  }
  const summary = vexImportSummary(res.data);
  vexBanner.value = { tone: 'ok', text: summary };
  showToast('OpenVEX imported', summary, 'success');
  await loadSuppressions();
  emit('changed');
};

const onSuppressionCreated = async () => {
  await loadSuppressions();
  emit('changed');
};

const closeModal = () => {
  if (!showNewDialog.value) emit('close');
};

const onEsc = () => {
  if (!showNewDialog.value) emit('close');
};

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) return;
    vexBanner.value = null;
    query.value = '';
    scopeFilter.value = 'all';
    loadSuppressions();
    loadIntel();
  },
  { immediate: true },
);
</script>

<style scoped>
.sup-modal { width: min(960px, 100%); max-width: 960px; max-height: 88vh; overflow-y: auto; }
.sup-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; margin-bottom: 1rem; }
.sup-subtitle { margin: 0.25rem 0 0; font-size: 0.85rem; color: var(--text-dim); }
.sup-header-actions { display: flex; gap: 0.5rem; flex-shrink: 0; }

.sup-intel {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  padding: 0.7rem 0.9rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--bg-input);
  margin-bottom: 0.9rem;
  flex-wrap: wrap;
}
.sup-intel-warn { border-color: rgba(245, 158, 11, 0.45); }
.sup-intel-copy { min-width: 0; flex: 1; }
.sup-intel-text { margin: 0; font-size: 0.82rem; color: var(--text-main); }
.sup-intel-err { margin: 0.25rem 0 0; font-size: 0.76rem; color: var(--error); }

.sup-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.6rem;
  align-items: center;
  margin-bottom: 0.9rem;
}
.sup-input {
  padding: 0.45rem 0.65rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font: inherit;
  font-size: 0.83rem;
}
.sup-search { flex: 1; min-width: 180px; }
.sup-select { width: auto; }
.sup-vex-days { width: auto; font-size: 0.78rem; padding: 0.35rem 0.5rem; }
.sup-check { display: flex; align-items: center; gap: 0.4rem; font-size: 0.82rem; color: var(--text-dim); cursor: pointer; }
.sup-vex-actions { display: flex; flex-wrap: wrap; gap: 0.45rem; align-items: center; margin-left: auto; }
.sup-sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }

.sup-banner { padding: 0.55rem 0.75rem; border-radius: var(--radius-md); font-size: 0.82rem; margin: 0 0 0.85rem; }
.sup-banner-ok { background: rgba(var(--success-rgb), 0.12); color: var(--success); }
.sup-banner-err { background: rgba(var(--error-rgb), 0.12); color: var(--error); }

.sup-state { padding: 1.5rem; text-align: center; color: var(--text-mute); font-size: 0.9rem; }
.sup-err { color: var(--error); }

.sup-table-wrap { overflow-x: auto; }
.sup-table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
.sup-table th { text-align: left; color: var(--text-mute); font-weight: 600; padding: 0.5rem; }
.sup-table td { padding: 0.55rem 0.5rem; border-top: 1px solid var(--border); vertical-align: top; }
.sup-row-expired { opacity: 0.68; }
.sup-vuln { font-weight: 700; white-space: nowrap; }
.sup-target { font-size: 0.75rem; color: var(--text-dim); margin-top: 0.2rem; word-break: break-all; }
.sup-reason { max-width: 260px; line-height: 1.35; }
.sup-muted { font-size: 0.74rem; color: var(--text-mute); }
.sup-col-act { text-align: right; white-space: nowrap; }
</style>
