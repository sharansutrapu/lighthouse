<template>
  <div class="scans-view animate-fade-in">
    <div class="view-header">
      <div class="title-group">
        <h1 class="page-title">Vulnerability Scans</h1>
        <p class="page-desc">
          Run on-demand security scans across your containers to identify CVEs.
        </p>
      </div>
      <div class="header-actions" style="display: flex; gap: 0.75rem; align-items: center; flex-wrap: wrap; justify-content: flex-end;">
        <div class="search-box glass" style="margin: 0; min-width: 240px;">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            type="text"
            v-model="searchQuery"
            aria-label="Search containers or images"
            placeholder="Search containers or images..."
          />
        </div>

        <button class="page-btn glass" @click="showSuppressionsModal = true">
          Suppressions
        </button>

        <button
          v-if="containers.some(c => scanResults[c.id])"
          class="page-btn glass"
          @click="showExportModal = true"
        >
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
            <polyline points="7 10 12 15 17 10"></polyline>
            <line x1="12" y1="15" x2="12" y2="3"></line>
          </svg>
          Export
        </button>

        <button
          v-if="canRunScans"
          class="page-btn primary"
          @click="scanAll"
          :disabled="isScanningAll || scannableContainers.length === 0"
        >
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5" :class="{ spinning: isScanningAll }">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
          </svg>
          {{ isScanningAll ? 'Scanning...' : 'Scan All' }}
        </button>
        <button class="page-btn primary" @click="fetchContainers" :disabled="loading">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5" :class="{ spinning: loading }">
            <polyline points="23 4 23 10 17 10"></polyline>
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
          </svg>
          Refresh List
        </button>
      </div>
    </div>

    <div v-if="loading && containers.length === 0" class="empty-state">
      <span class="pulse-dot"></span> Loading containers...
    </div>

    <div v-else class="scans-grid">
      <article v-for="c in sortedContainers" :key="`${c.node_id || sharedState.localNodeId || 'local'}:${c.id}`" class="scan-card shadow-lg" :class="{ 'is-platform': c.is_platform }">
        <div class="card-header">
          <h3>
            {{ displayName(c) }}
            <span v-if="c.is_platform" class="platform-badge" style="font-size: 0.6rem; padding: 0.1rem 0.3rem; margin-left: 0.3rem;">⚡ PLATFORM</span>
          </h3>
          <span :class="['status-badge', c.state]">{{ c.state }}</span>
        </div>
        <div class="card-body">
          <div class="info-row">
            <span class="label">Image</span>
            <span class="value mono" style="word-break: break-all;">{{ c.image }}</span>
          </div>

          <div v-if="sharedState.deploymentMode === 'hub'" class="info-row">
            <span class="label">Node</span>
            <span class="value mono">{{ c.node_id || sharedState.localNodeId }}</span>
          </div>

          <div v-if="c.capabilities?.scan === false" class="scan-result-summary pending">
            <span>Remote scanning is not available yet</span>
          </div>
          <div v-else-if="scanResults[c.id]" class="scan-result-summary">
            <div class="severity-badges">
              <span class="sev-badge critical" v-if="scanResults[c.id].error" :title="scanResults[c.id].error">
                Scan failed
              </span>
              <span class="sev-badge critical" v-if="!scanResults[c.id].error && scanResults[c.id].counts.CRITICAL > 0">
                {{ scanResults[c.id].counts.CRITICAL }} Critical
              </span>
              <span class="sev-badge high" v-if="scanResults[c.id].counts.HIGH > 0">
                {{ scanResults[c.id].counts.HIGH }} High
              </span>
              <span class="sev-badge medium" v-if="scanResults[c.id].counts.MEDIUM > 0">
                {{ scanResults[c.id].counts.MEDIUM }} Med
              </span>
              <span class="sev-badge low" v-if="scanResults[c.id].counts.LOW > 0">
                {{ scanResults[c.id].counts.LOW }} Low
              </span>
              <span class="sev-badge unknown" v-if="scanResults[c.id].counts.UNKNOWN > 0">
                {{ scanResults[c.id].counts.UNKNOWN }} Unknown
              </span>
              <span class="sev-badge kev" v-if="!scanResults[c.id].error && scanResults[c.id].kev > 0" title="Listed in CISA Known Exploited Vulnerabilities">
                {{ scanResults[c.id].kev }} KEV
              </span>
              <span class="sev-badge suppressed" v-if="!scanResults[c.id].error && scanResults[c.id].suppressedCount > 0">
                {{ scanResults[c.id].suppressedCount }} Suppressed
              </span>
              <span class="sev-badge success" v-if="!scanResults[c.id].error && scanResults[c.id].total === 0">
                0 Vulnerabilities
              </span>
            </div>
            <div class="scan-meta-line">
              <span>Last Scanned: {{ formatScanTime(scanResults[c.id].createdAt) }}</span>
              <span v-if="!scanResults[c.id].error && scanResults[c.id].fixable > 0">
                · {{ scanResults[c.id].fixable }} fixable
              </span>
            </div>
          </div>
          <div v-else class="scan-result-summary pending">
            <span>No scan run yet</span>
          </div>
        </div>

        <div class="card-footer">
          <button
            v-if="c.capabilities?.scan !== false && c.image"
            class="page-btn glass sm"
            @click="openHistory(c)"
          >
            History
          </button>
          <button
            class="page-btn cancel sm"
            v-if="scanResults[c.id]"
            @click="viewDetails(c)"
          >
            Details
          </button>
          <button
            class="page-btn glass sm"
            v-if="scanResults[c.id]"
            @click="exportContainer(c)"
          >
            Export
          </button>
          <button
            v-if="c.capabilities?.scan !== false && canRunScans"
            class="page-btn primary sm"
            :disabled="scanning[c.id]"
            @click="triggerScan(c)"
          >
            {{ scanning[c.id] ? 'Scanning...' : (scanResults[c.id] ? 'Rescan' : 'Run Scan') }}
          </button>
        </div>
      </article>
    </div>

    <!-- Details Modal -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showModal && activeScan" class="modal-overlay" @click.self="closeModal">
          <div ref="detailsRef" class="modal-content shadow-2xl details-modal" style="max-width: 880px; max-height: 88vh; overflow-y: auto;" role="dialog" aria-modal="true" aria-labelledby="scan-details-title">
            <div class="modal-header details-header">
              <div>
                <h3 id="scan-details-title">Scan Results: {{ activeContainerName }}</h3>
                <p v-if="activeContainer" class="mono details-image">{{ activeContainer.image }}</p>
              </div>
              <span v-if="activeScanSummary" class="details-count">
                Showing {{ filteredFindings.length }} of {{ allFindings.length }} finding{{ allFindings.length === 1 ? '' : 's' }}
              </span>
            </div>

            <div class="layer-tabs" role="tablist" aria-label="Vulnerability layer">
              <button
                type="button"
                role="tab"
                :aria-selected="layerFilter === 'all'"
                :class="['layer-tab', { active: layerFilter === 'all' }]"
                @click="layerFilter = 'all'"
              >
                All ({{ layerCounts.all }})
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="layerFilter === 'os'"
                :class="['layer-tab', { active: layerFilter === 'os' }]"
                @click="layerFilter = 'os'"
              >
                OS Level ({{ layerCounts.os }})
              </button>
              <button
                type="button"
                role="tab"
                :aria-selected="layerFilter === 'app'"
                :class="['layer-tab', { active: layerFilter === 'app' }]"
                @click="layerFilter = 'app'"
              >
                Application Level ({{ layerCounts.app }})
              </button>
            </div>

            <div class="details-toolbar">
              <input
                v-model="detailsQuery"
                type="text"
                class="details-input"
                placeholder="Filter by CVE, package or title…"
                aria-label="Filter findings"
              />
              <label class="details-toggle">
                <input v-model="fixableOnly" type="checkbox" />
                <span>Fixable only</span>
              </label>
              <label class="details-toggle">
                <input v-model="showSuppressed" type="checkbox" />
                <span>
                  Show suppressed
                  <template v-if="activeScanSummary?.suppressedCount">
                    ({{ activeScanSummary.suppressedCount }})
                  </template>
                </span>
              </label>
            </div>

            <div v-if="activeScanSummary?.error" class="empty-state" style="color: var(--error);">
              Scan failed: {{ activeScanSummary.error }}
            </div>
            <div class="vuln-list" v-else-if="filteredFindings.length">
              <div class="vuln-item" v-for="f in filteredFindings" :key="f.key" :class="{ 'vuln-suppressed': f.suppressed }">
                <div class="vuln-header">
                  <span :class="['vuln-badge', f.severity.toLowerCase()]">{{ f.severity }}</span>
                  <span
                    v-if="f.priority !== null"
                    :class="['prio', priorityStyle(f.priority).cssClass]"
                    :title="`Priority ${f.priority}/100`"
                  >
                    {{ priorityStyle(f.priority).label }} ({{ f.priority }})
                  </span>
                  <span
                    v-if="f.kev"
                    class="badge badge-error"
                    title="Listed by CISA as Known Exploited Vulnerability"
                  >
                    KEV
                  </span>
                  <span
                    class="epss-pill"
                    :title="f.percentile != null ? `EPSS percentile ${Math.round(f.percentile * 100)}%` : 'EPSS 30-day exploitation probability'"
                  >
                    EPSS {{ formatEpss(f.epss) }}
                  </span>
                  <span
                    v-if="f.suppressed"
                    class="badge badge-dim"
                    :title="f.suppression?.reason || 'Suppressed'"
                  >
                    Suppressed
                  </span>
                  <a v-if="safeHref(f.url)" :href="safeHref(f.url)" target="_blank" rel="noopener noreferrer" class="vuln-id">{{ f.id }}</a>
                  <span v-else class="vuln-id" style="text-decoration: none; cursor: default;">{{ f.id }}</span>
                  <span :class="['layer-pill', f.layer === 'os' ? 'layer-os' : 'layer-app']">
                    {{ f.layer === 'os' ? 'OS' : 'App' }}{{ f.targetType ? ` · ${f.targetType}` : '' }}
                  </span>
                  <span class="vuln-pkg">{{ f.pkg }}</span>
                  <span v-if="f.target" class="vuln-target">{{ f.target }}</span>
                  <button
                    v-if="canRunScans && !f.suppressed"
                    class="page-btn glass sm vuln-suppress-btn"
                    @click="openSuppress(f)"
                  >
                    Suppress
                  </button>
                </div>
                <p class="vuln-desc">{{ f.title || 'No description available' }}</p>
                <div class="vuln-meta">
                  <span>Installed: <strong class="mono">{{ f.installed }}</strong></span>
                  <span v-if="f.fixed">Fixed: <strong class="mono">{{ f.fixed }}</strong></span>
                  <span v-else class="no-fix">No fix available yet</span>
                  <span v-if="f.suppressed && f.suppression?.reason" class="suppression-note">
                    Reason: {{ f.suppression.reason }}
                  </span>
                </div>
              </div>
            </div>
            <div v-else class="empty-state">
              {{ allFindings.length ? 'No findings match the current filters.' : 'No vulnerabilities found!' }}
            </div>

            <div class="modal-actions" style="margin-top: 1.5rem;">
              <button class="modal-btn cancel" @click="closeModal">Close</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- Export Modal -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showExportModal" class="modal-overlay" @click.self="showExportModal = false">
          <div ref="exportRef" class="modal-content shadow-2xl" style="max-width: 540px; max-height: 85vh; overflow-y: auto;" role="dialog" aria-modal="true" aria-labelledby="scan-export-title">
            <div class="modal-header">
              <h3 id="scan-export-title">Export Vulnerability Reports</h3>
            </div>

            <section class="export-section">
              <h4 class="export-heading">Fleet Report (CSV / JSON)</h4>
              <p class="export-desc">
                Download a prioritised report of the latest findings across all visible images, including EPSS, KEV, and priority scores.
              </p>
              <div class="export-toggles">
                <label class="details-toggle">
                  <input v-model="reportFixableOnly" type="checkbox" />
                  <span>Fixable only</span>
                </label>
                <label class="details-toggle">
                  <input v-model="reportIncludeSuppressed" type="checkbox" />
                  <span>Include suppressed</span>
                </label>
              </div>
              <div style="display: flex; gap: 0.75rem; flex-wrap: wrap;">
                <button class="page-btn primary sm" :disabled="!!reportDownloading" @click="downloadReport('csv')">
                  {{ reportDownloading === 'csv' ? 'Downloading…' : 'Download CSV' }}
                </button>
                <button class="page-btn glass sm" :disabled="!!reportDownloading" @click="downloadReport('json')">
                  {{ reportDownloading === 'json' ? 'Downloading…' : 'Download JSON' }}
                </button>
              </div>
            </section>

            <section class="export-section" style="margin-top: 1.25rem; padding-top: 1rem; border-top: 1px solid var(--border);">
              <h4 class="export-heading">Selected Container Scans (JSON)</h4>
              <div style="margin-bottom: 0.75rem;">
                <button class="page-btn glass sm" @click="toggleSelectAll">
                  {{ isAllSelected ? 'Deselect All' : 'Select All' }}
                </button>
              </div>
              <div style="display: flex; flex-direction: column; gap: 0.5rem; max-height: 260px; overflow-y: auto; background: var(--bg-input); padding: 0.85rem; border-radius: var(--radius-md); border: 1px solid var(--border);">
                <label
                  v-for="c in containers.filter(c => scanResults[c.id])"
                  :key="c.id"
                  style="display: flex; align-items: center; gap: 0.75rem; cursor: pointer; padding: 0.4rem; border-radius: var(--radius-sm); transition: background 0.2s;"
                  :style="selectedScans.has(c.id) ? 'background: rgba(var(--accent-rgb), 0.1);' : ''"
                >
                  <input
                    type="checkbox"
                    :checked="selectedScans.has(c.id)"
                    @change="toggleSelection(c)"
                    style="cursor: pointer; transform: scale(1.15); accent-color: var(--accent);"
                  />
                  <span style="font-weight: 600;">{{ displayName(c) }}</span>
                  <span class="mono" style="font-size: 0.7rem; color: var(--text-mute); margin-left: auto;">
                    {{ scanResults[c.id].total }} Vulns
                  </span>
                </label>
              </div>
            </section>

            <div class="modal-actions" style="margin-top: 1.5rem; justify-content: flex-end; display: flex; gap: 1rem;">
              <button class="page-btn cancel" @click="showExportModal = false">Close</button>
              <button class="page-btn primary" @click="exportSelected" :disabled="selectedScans.size === 0">
                Export {{ selectedScans.size }} Selected
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <HistoryModal
      :open="showHistoryModal"
      :image="historyImage"
      @close="showHistoryModal = false"
    />

    <SuppressDialog
      :open="showSuppressDialog"
      :vuln-id="suppressTarget.vulnId"
      :image="suppressTarget.image"
      :is-admin="isAdmin"
      @close="showSuppressDialog = false"
      @saved="onSuppressionChanged"
    />

    <SuppressionsModal
      :open="showSuppressionsModal"
      :is-admin="isAdmin"
      @close="showSuppressionsModal = false"
      @changed="onSuppressionChanged"
    />
  </div>
</template>

<script setup>
// Vulnerability scanning page: shows the most recent Trivy scan result per
// container with EPSS/KEV enrichment, priority scoring, scan history/diff,
// suppressions management, and CSV/JSON report export.
import { ref, computed, onMounted, onUnmounted, watch } from 'vue';
import { useContainers } from '../composables/useContainers';
import { apiFetch, getAPIError } from '../utils/apiFetch';
import { showToast, sharedState } from '../utils/sharedState';
import { confirmDialog } from '../components/ui/useConfirm.js';
import { useModalA11y } from '../composables/useModalA11y';
import {
  classifyTargetLayer,
  countByLayer,
  parseScanResult,
  flattenFindings,
  sortFindings,
  filterFindings,
  priorityStyle,
  formatEpss,
  reportUrl,
  downloadName,
} from '../features/supply/scanLogic.js';
import { downloadFromApi } from '../features/supply/download.js';
import HistoryModal from '../features/supply/HistoryModal.vue';
import SuppressDialog from '../features/supply/SuppressDialog.vue';
import SuppressionsModal from '../features/supply/SuppressionsModal.vue';

const { containers, loading, fetchContainers } = useContainers();

const displayName = (c) => (c?.name || c?.id || '').replace(/^\//, '');
// Vulnerability reference links come from scanner data; only web URLs are linked.
const safeHref = (url) => (typeof url === 'string' && /^https?:\/\//i.test(url) ? url : '');
const formatScanTime = (value) => {
  const date = value ? new Date(value) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : 'Unknown';
};

const isAdmin = computed(() => Boolean(sharedState.currentUser?.is_admin));
const canRunScans = computed(() => Boolean(sharedState.currentUser?.is_admin || sharedState.currentUser?.can_run_scans));

const searchQuery = ref('');
const scannableContainers = computed(() => containers.value.filter((container) => container.capabilities?.scan !== false));

const sortedContainers = computed(() => {
  let list = containers.value;

  const query = searchQuery.value.toLowerCase().trim();
  if (query) {
    list = list.filter(c => {
      const name = (c.name || '').toLowerCase();
      const image = (c.image || '').toLowerCase();
      return name.includes(query) || image.includes(query);
    });
  }

  return [...list].sort((a, b) => {
    if (a.is_platform && !b.is_platform) return -1;
    if (!a.is_platform && b.is_platform) return 1;
    return (a.name || '').localeCompare(b.name || '');
  });
});

const scanning = ref({});
const scanResults = ref({});
const isScanningAll = ref(false);
const selectedScans = ref(new Set());
const detailsRef = ref(null);
const exportRef = ref(null);
const pollTimers = new Map();
// Containers whose stored scan has already been fetched; the container list
// refreshes every few seconds and must not re-request every scan each time.
const loadedScanIds = new Set();
let disposed = false;

const isAllSelected = computed(() => {
  if (containers.value.length === 0) return false;
  const scansWithResults = containers.value.filter(c => scanResults.value[c.id]);
  return scansWithResults.length > 0 && selectedScans.value.size === scansWithResults.length;
});

const toggleSelection = (c) => {
  if (!scanResults.value[c.id]) return;
  const newSet = new Set(selectedScans.value);
  if (newSet.has(c.id)) {
    newSet.delete(c.id);
  } else {
    newSet.add(c.id);
  }
  selectedScans.value = newSet;
};

const toggleSelectAll = () => {
  if (isAllSelected.value) {
    selectedScans.value = new Set();
  } else {
    const allWithResults = containers.value.filter(c => scanResults.value[c.id]).map(c => c.id);
    selectedScans.value = new Set(allWithResults);
  }
};

const downloadJSON = (filename, data) => {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
};

const buildContainerExportPayload = (c) => ({
  container: displayName(c),
  image: c.image,
  scan_date: scanResults.value[c.id].createdAt,
  results: (scanResults.value[c.id].data?.Results || [])
    .map(target => ({
      target: target.Target,
      layer: classifyTargetLayer(target),
      type: target.Type || null,
      vulnerabilities: (target.Vulnerabilities || [])
        .filter(v => !v.suppressed)
        .map(v => ({
          id: v.VulnerabilityID,
          package: v.PkgName,
          installed_version: v.InstalledVersion,
          fixed_version: v.FixedVersion || null,
          severity: v.Severity,
          priority: v.priority ?? null,
          kev: v.kev === true,
          epss: v.epss ?? null,
          title: v.Title || '',
          url: v.PrimaryURL || '',
        })),
    }))
    .filter(target => target.vulnerabilities.length > 0),
});

const exportContainer = (c) => {
  if (!scanResults.value[c.id]) return;
  const slug = displayName(c).replace(/[^a-zA-Z0-9._-]+/g, '_');
  const dateStr = new Date().toISOString().split('T')[0];
  downloadJSON(`lighthouse-scan-${slug}-${dateStr}.json`, buildContainerExportPayload(c));
  showToast('Export Successful', `Exported ${displayName(c)} scan to JSON.`, 'success');
};

const exportSelected = () => {
  if (selectedScans.value.size === 0) return;
  const dataToExport = containers.value
    .filter(c => selectedScans.value.has(c.id) && scanResults.value[c.id])
    .map(buildContainerExportPayload);

  downloadJSON(`lighthouse-scans-${new Date().toISOString().split('T')[0]}.json`, dataToExport);
  showToast('Export Successful', `Exported ${dataToExport.length} scan(s) to JSON.`, 'success');
  showExportModal.value = false;
  selectedScans.value = new Set();
};

const reportFixableOnly = ref(false);
const reportIncludeSuppressed = ref(false);
const reportDownloading = ref('');

const downloadReport = async (format) => {
  if (reportDownloading.value) return;
  reportDownloading.value = format;
  try {
    const url = reportUrl({
      format,
      fixableOnly: reportFixableOnly.value,
      includeSuppressed: reportIncludeSuppressed.value,
    });
    await downloadFromApi(url, downloadName('lighthouse-vulnerabilities', format));
    showToast('Report Downloaded', `Downloaded vulnerability report as ${format.toUpperCase()}.`, 'success');
  } catch (err) {
    showToast('Export Failed', err.message, 'error');
  } finally {
    reportDownloading.value = '';
  }
};

const showModal = ref(false);
const showExportModal = ref(false);
const activeContainerId = ref(null);
const activeContainerName = ref('');
const detailsQuery = ref('');
const fixableOnly = ref(false);
const showSuppressed = ref(false);
const layerFilter = ref('all');

const activeContainer = computed(() =>
  containers.value.find(c => c.id === activeContainerId.value) || null,
);
const activeScanSummary = computed(() =>
  activeContainerId.value ? scanResults.value[activeContainerId.value] || null : null,
);
const activeScan = computed(() => activeScanSummary.value?.data || null);

const allFindings = computed(() => sortFindings(flattenFindings(activeScan.value)));
const layerCounts = computed(() =>
  countByLayer(allFindings.value, {
    fixableOnly: fixableOnly.value,
    showSuppressed: showSuppressed.value,
    query: detailsQuery.value,
  }),
);
const filteredFindings = computed(() =>
  filterFindings(allFindings.value, {
    fixableOnly: fixableOnly.value,
    showSuppressed: showSuppressed.value,
    query: detailsQuery.value,
    layer: layerFilter.value,
  }),
);

const showHistoryModal = ref(false);
const historyImage = ref('');

const openHistory = (c) => {
  historyImage.value = c.image;
  showHistoryModal.value = true;
};

const showSuppressionsModal = ref(false);
const showSuppressDialog = ref(false);
const suppressTarget = ref({ vulnId: '', image: '' });

const openSuppress = (finding) => {
  suppressTarget.value = {
    vulnId: finding.id,
    image: activeContainer.value?.image || '',
  };
  showSuppressDialog.value = true;
};

const scanAll = async () => {
  if (isScanningAll.value) return;
  const targets = scannableContainers.value.filter((c) => c.image && !scanning.value[c.id]);
  if (targets.length === 0) return;
  const confirmed = await confirmDialog({
    title: 'Scan all containers',
    message: `Start vulnerability scans for ${targets.length} container${targets.length === 1 ? '' : 's'}? Scans run a few at a time and can take several minutes.`,
    confirmText: 'Scan all',
    variant: 'warning',
  });
  if (!confirmed) return;

  isScanningAll.value = true;
  showToast('Scan All Started', `Initiated vulnerability scans for ${targets.length} containers`, 'info');

  const outcomes = [];
  const queue = [...targets];
  const worker = async () => {
    while (queue.length > 0 && !disposed) {
      outcomes.push(await triggerScan(queue.shift(), { quiet: true }));
    }
  };
  await Promise.all(Array.from({ length: Math.min(3, targets.length) }, worker));
  if (disposed) return;
  isScanningAll.value = false;

  const completed = outcomes.filter((o) => o === 'complete').length;
  const problems = outcomes.length - completed;
  showToast(
    problems ? 'Scan All Finished With Issues' : 'Scan All Complete',
    problems ? `${completed} of ${outcomes.length} scans completed; ${problems} failed or timed out.` : `All ${completed} scans completed.`,
    problems ? 'warning' : 'success',
  );
};

const loadScanForContainer = async (c, oldDate = null) => {
  try {
    const res = await apiFetch(
      `/api/images/scans?image=${encodeURIComponent(c.image)}&enrich=1&include_suppressed=1`,
    );
    if (disposed) return false;
    if (res.ok) {
      const text = await res.text();
      if (text && text.trim() !== '') {
        const wrapper = JSON.parse(text);
        const scanDate = new Date(wrapper.created_at);

        if (oldDate && scanDate.getTime() <= oldDate.getTime()) {
          return false;
        }

        if (scanning.value[c.id] && !oldDate) {
          return false;
        }

        scanResults.value[c.id] = parseScanResult(wrapper);
        return true;
      }
    }
  } catch (err) {
    // No stored scan (or an unreadable one) simply leaves the card as "No scan run yet".
  }
  return false;
};

const loadAllScanHistories = async (force = false) => {
  const promises = scannableContainers.value
    .filter((c) => c.image && (force || !loadedScanIds.has(c.id)))
    .map(async (c) => {
      loadedScanIds.add(c.id);
      await loadScanForContainer(c);
    });
  await Promise.all(promises);
};

const onSuppressionChanged = async () => {
  await loadAllScanHistories(true);
};

// waitForScan polls (every 10s, up to 5 minutes) until a scan newer than
// oldDate is stored for the container.
const waitForScan = (c, oldDate) => new Promise((resolve) => {
  let attempts = 0;
  const poll = async () => {
    pollTimers.delete(c.id);
    if (disposed) return resolve(false);
    const loaded = await loadScanForContainer(c, oldDate);
    if (disposed) return resolve(false);
    if (loaded) return resolve(true);
    attempts += 1;
    if (attempts >= 30) return resolve(false);
    pollTimers.set(c.id, setTimeout(poll, 10000));
  };
  pollTimers.set(c.id, setTimeout(poll, 10000));
});

// triggerScan starts a scan and resolves with 'complete', 'timeout',
// 'failed' or 'skipped'. `quiet` suppresses per-container toasts (Scan All
// reports one summary).
const triggerScan = async (c, { quiet = false } = {}) => {
  if (c.capabilities?.scan === false) {
    if (!quiet) showToast('Remote workload', `Scanning on ${c.node_id} is not available yet.`, 'info');
    return 'skipped';
  }
  if (scanning.value[c.id]) return 'skipped';
  const previous = scanResults.value[c.id];
  const oldDate = previous ? new Date(previous.createdAt) : new Date(0);

  scanning.value[c.id] = true;
  try {
    const res = await apiFetch(`/api/containers/${encodeURIComponent(c.id)}/scan?image=${encodeURIComponent(c.image)}`, {
      method: 'POST',
    });

    if (!res.ok) {
      throw new Error(await getAPIError(res, 'Scan failed'));
    }

    if (!quiet) showToast('Scan Started', `Vulnerability scan initiated for ${displayName(c)}`, 'success');

    const loaded = await waitForScan(c, oldDate);
    if (disposed) return 'skipped';
    if (loaded) {
      if (!quiet) showToast('Scan Complete', `Found ${scanResults.value[c.id]?.total ?? 0} vulnerabilities in ${displayName(c)}`, 'success');
      return 'complete';
    }
    if (!quiet) showToast('Timeout', 'Scan is taking too long.', 'warning');
    return 'timeout';
  } catch (err) {
    if (!quiet) showToast('Scan Failed', err.message, 'error');
    return 'failed';
  } finally {
    if (!disposed) scanning.value[c.id] = false;
  }
};

const viewDetails = (c) => {
  if (!scanResults.value[c.id]) return;
  activeContainerId.value = c.id;
  activeContainerName.value = displayName(c);
  detailsQuery.value = '';
  fixableOnly.value = false;
  showSuppressed.value = false;
  layerFilter.value = 'all';
  showModal.value = true;
};

const closeModal = () => {
  showModal.value = false;
  activeContainerId.value = null;
};

const closeExportModal = () => {
  showExportModal.value = false;
};

watch(containers, (newVal) => {
  if (newVal && newVal.length > 0) {
    loadAllScanHistories();
  }
}, { immediate: true });

useModalA11y(() => showModal.value && !!activeScan.value, detailsRef, closeModal);
useModalA11y(showExportModal, exportRef, closeExportModal);

onMounted(() => {
  fetchContainers();
});

onUnmounted(() => {
  disposed = true;
  for (const timer of pollTimers.values()) clearTimeout(timer);
  pollTimers.clear();
});
</script>

<style scoped>
.scans-view { padding: 0; }
.view-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  margin-bottom: 2rem;
}
.scans-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 1.5rem;
}
.scan-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 1.25rem;
  display: flex;
  flex-direction: column;
}
.card-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 1rem;
  gap: 1rem;
}
.card-header h3 {
  margin: 0;
  font-weight: 800;
  font-size: 1.1rem;
  white-space: normal;
  overflow: hidden;
  word-break: break-all;
  min-width: 0;
}
.status-badge {
  padding: 0.2rem 0.6rem;
  border-radius: 20px;
  font-size: 0.75rem;
  font-weight: 800;
  text-transform: uppercase;
  flex-shrink: 0;
}
.status-badge.running { background: rgba(var(--success-rgb), 0.2); color: var(--success); }
.status-badge.exited, .status-badge.stopped { background: rgba(var(--error-rgb), 0.2); color: var(--error); }

.card-body {
  display: flex;
  flex-direction: column;
  gap: 1rem;
  margin-bottom: 1.5rem;
  flex-grow: 1;
}
.info-row {
  display: flex;
  flex-direction: column;
}
.info-row .label { font-size: 0.75rem; color: var(--text-mute); font-weight: 600; text-transform: uppercase; }
.info-row .value { font-size: 0.85rem; color: var(--text-main); }

.scan-result-summary {
  padding: 1rem;
  border-radius: var(--radius-md);
  background: var(--bg-input);
  border: 1px solid var(--border);
}
.scan-result-summary.pending {
  display: flex;
  justify-content: center;
  color: var(--text-mute);
  font-size: 0.85rem;
  font-style: italic;
}
.severity-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}
.sev-badge {
  font-size: 0.75rem;
  padding: 0.2rem 0.5rem;
  border-radius: 4px;
  font-weight: 700;
}
.sev-badge.critical { background: rgba(var(--error-rgb), 0.2); color: var(--error); }
.sev-badge.high { background: rgba(249, 115, 22, 0.2); color: #f97316; }
.sev-badge.medium { background: rgba(var(--warning-rgb), 0.2); color: var(--warning); }
.sev-badge.low { background: rgba(var(--text-mute-rgb), 0.2); color: var(--text-main); }
.sev-badge.unknown { background: var(--bg-subtle); color: var(--text-mute); border: 1px solid var(--border); }
.sev-badge.kev { background: rgba(var(--error-rgb), 0.25); color: var(--error); border: 1px solid rgba(var(--error-rgb), 0.4); }
.sev-badge.suppressed { background: var(--bg-subtle); color: var(--text-dim); border: 1px solid var(--border); }
.sev-badge.success { background: rgba(var(--success-rgb), 0.2); color: var(--success); }

.scan-meta-line {
  margin-top: 0.5rem;
  font-size: 0.75rem;
  color: var(--text-mute);
}

.card-footer {
  display: flex;
  gap: 0.6rem;
  justify-content: flex-end;
  flex-wrap: wrap;
}

.spinning { animation: spin 0.9s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }

/* Details Modal */
.details-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
}
.details-image { font-size: 0.78rem; color: var(--text-mute); margin: 0.25rem 0 0; word-break: break-all; }
.details-count { font-size: 0.8rem; color: var(--text-mute); white-space: nowrap; }
.layer-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-top: 0.9rem;
}
.layer-tab {
  padding: 0.35rem 0.75rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-dim);
  font: inherit;
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
}
.layer-tab.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #fff;
}
.layer-pill {
  font-size: 0.68rem;
  font-weight: 700;
  padding: 0.1rem 0.4rem;
  border-radius: 4px;
  border: 1px solid var(--border);
}
.layer-pill.layer-os { background: rgba(59, 130, 246, 0.14); color: #3b82f6; border-color: rgba(59, 130, 246, 0.35); }
.layer-pill.layer-app { background: rgba(168, 85, 247, 0.14); color: #a855f7; border-color: rgba(168, 85, 247, 0.35); }
.details-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: center;
  margin: 0.9rem 0 1rem;
}
.details-input {
  flex: 1;
  min-width: 180px;
  padding: 0.45rem 0.7rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font: inherit;
  font-size: 0.85rem;
}
.details-toggle {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.82rem;
  color: var(--text-dim);
  cursor: pointer;
}

.vuln-item {
  background: var(--bg-input);
  border: 1px solid var(--border);
  padding: 1rem;
  border-radius: var(--radius-md);
  margin-bottom: 0.75rem;
}
.vuln-item.vuln-suppressed {
  opacity: 0.7;
  border-style: dashed;
}
.vuln-header {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.55rem;
  margin-bottom: 0.5rem;
}
.vuln-badge {
  font-size: 0.65rem;
  padding: 0.15rem 0.4rem;
  border-radius: 4px;
  font-weight: 800;
  text-transform: uppercase;
}
.vuln-badge.critical { background: var(--error); color: white; }
.vuln-badge.high { background: #f97316; color: white; }
.vuln-badge.medium { background: var(--warning); color: #1e293b; }
.vuln-badge.low { background: var(--bg-subtle); color: var(--text-main); }
.vuln-badge.unknown { background: var(--bg-subtle); color: var(--text-mute); border: 1px solid var(--border); }

.prio { font-size: 0.7rem; font-weight: 800; padding: 0.12rem 0.45rem; border-radius: 4px; text-transform: uppercase; }
.prio-urgent { background: rgba(var(--error-rgb), 0.2); color: var(--error); }
.prio-high { background: rgba(var(--warning-rgb), 0.2); color: var(--warning); }
.prio-medium { background: rgba(var(--accent-rgb), 0.18); color: var(--accent); }
.prio-low { background: var(--bg-subtle); color: var(--text-mute); }

.epss-pill {
  font-size: 0.72rem;
  padding: 0.12rem 0.45rem;
  border-radius: 4px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  color: var(--text-dim);
  font-weight: 600;
}

.vuln-id { font-weight: 700; color: var(--accent); text-decoration: none; }
.vuln-id:hover { text-decoration: underline; }
.vuln-pkg { font-size: 0.85rem; color: var(--text-dim); font-weight: 600; }
.vuln-target { font-size: 0.75rem; color: var(--text-mute); }
.vuln-suppress-btn { margin-left: auto; }
.vuln-desc { font-size: 0.85rem; color: var(--text-main); margin-bottom: 0.75rem; line-height: 1.4; }
.vuln-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 1.25rem;
  font-size: 0.8rem;
  color: var(--text-mute);
}
.no-fix { font-style: italic; }
.suppression-note { color: var(--text-dim); }

.export-heading { margin: 0 0 0.35rem; font-size: 0.95rem; font-weight: 700; }
.export-desc { margin: 0 0 0.75rem; font-size: 0.84rem; color: var(--text-mute); line-height: 1.4; }
.export-toggles { display: flex; gap: 1rem; margin-bottom: 0.75rem; flex-wrap: wrap; }

@media (max-width: 640px) {
  .view-header {
    flex-direction: column;
    align-items: flex-start;
    gap: 1rem;
  }
  .card-footer {
    flex-direction: column;
  }
  .card-footer .page-btn {
    width: 100%;
  }
  .vuln-meta {
    flex-direction: column;
    gap: 0.5rem;
  }
}
</style>
