<template>
  <div class="audit-manager">
    <!-- Chain verification & actions bar -->
    <div class="audit-status-bar">
      <div class="chain-status-group">
        <button
          type="button"
          class="chain-badge"
          :class="chainBadgeClass"
          :disabled="verifyingChain"
          @click="verifyChain"
          :title="chainTooltip"
        >
          <span class="chain-dot"></span>
          <span v-if="verifyingChain">Verifying chain...</span>
          <span v-else-if="chainResult === null">Chain unverified</span>
          <span v-else-if="chainResult.valid">
            Chain verified ({{ chainResult.checked }} chained<template v-if="chainResult.checkpoint_hash">, pruned checkpoint intact</template>)
          </span>
          <span v-else>
            Chain broken at #{{ chainResult.first_broken_id }}: {{ chainResult.reason }}
          </span>
        </button>
      </div>

      <div class="audit-action-btns">
        <button type="button" class="page-btn" @click="openSettingsModal">
          Settings
        </button>
        <button type="button" class="page-btn" :disabled="exporting" @click="exportAudit('csv')">
          Export CSV
        </button>
        <button type="button" class="page-btn" :disabled="exporting" @click="exportAudit('json')">
          Export JSON
        </button>
      </div>
    </div>

    <!-- Category chips -->
    <div class="category-chips" role="group" aria-label="Audit categories">
      <button
        type="button"
        class="cat-chip"
        :class="{ active: filters.category === '' }"
        @click="selectCategory('')"
      >
        All
      </button>
      <button
        v-for="cat in AUDIT_CATEGORIES"
        :key="cat"
        type="button"
        class="cat-chip"
        :class="{ active: filters.category === cat }"
        @click="selectCategory(cat)"
      >
        {{ cat }}
      </button>
    </div>

    <!-- Toolbar -->
    <div class="page-toolbar audit-toolbar">
      <div class="search-box">
        <svg
          viewBox="0 0 24 24"
          width="16"
          height="16"
          fill="none"
          stroke="currentColor"
          stroke-width="3"
        >
          <circle cx="11" cy="11" r="8"></circle>
          <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
        </svg>
        <input
          type="text"
          v-model="filters.q"
          placeholder="Search user, action, resource, or message..."
          aria-label="Search audit log"
          @keyup.enter="applyFilters"
        />
      </div>

      <div class="filter-group">
        <select v-model="filters.status" class="filter-select" aria-label="Filter by status" @change="applyFilters">
          <option value="">All statuses</option>
          <option v-for="st in AUDIT_STATUSES" :key="st" :value="st">{{ st }}</option>
        </select>

        <select v-model="filters.actorType" class="filter-select" aria-label="Filter by actor type" @change="applyFilters">
          <option value="">All actors</option>
          <option v-for="at in AUDIT_ACTOR_TYPES" :key="at" :value="at">{{ at }}</option>
        </select>

        <input
          type="text"
          v-model="filters.resource"
          class="filter-input-sm"
          placeholder="Resource contains..."
          aria-label="Filter by resource"
          @keyup.enter="applyFilters"
        />

        <button @click="openDateModal" class="page-btn" type="button">
          <svg
            viewBox="0 0 24 24"
            width="14"
            height="14"
            fill="none"
            stroke="currentColor"
            stroke-width="3"
          >
            <rect x="3" y="4" width="18" height="18" rx="2" ry="2"></rect>
            <line x1="16" y1="2" x2="16" y2="6"></line>
            <line x1="8" y1="2" x2="8" y2="6"></line>
            <line x1="3" y1="10" x2="21" y2="10"></line>
          </svg>
          {{ dateLabel }}
        </button>

        <button
          @click="applyFilters"
          class="page-btn primary"
          type="button"
          :disabled="loadingLogs"
        >
          <svg
            viewBox="0 0 24 24"
            width="16"
            height="16"
            fill="none"
            stroke="currentColor"
            stroke-width="3"
            :class="{ rotating: loadingLogs }"
          >
            <polyline points="23 4 23 10 17 10"></polyline>
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
          </svg>
          Refresh
        </button>
      </div>
    </div>

    <div v-if="logsError" class="audit-error" role="alert">
      <span>{{ logsError }}</span>
      <button type="button" class="btn-secondary" @click="applyFilters">Retry</button>
    </div>

    <div class="premium-table-container" :class="{ embedded }" :aria-busy="loadingLogs ? 'true' : 'false'">
      <table class="premium-table audit-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Initiator</th>
            <th>Category</th>
            <th>Action</th>
            <th>Resource</th>
            <th>Status</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody v-if="auditLogs.length > 0">
          <tr v-for="log in auditLogs" :key="log.id" class="audit-row">
            <td class="time-cell" data-label="Time">
              <span class="date-part">{{ formatAuditDate(log.timestamp) }}</span>
              <span class="time-part">{{ formatAuditTimeOnly(log.timestamp) }}</span>
            </td>
            <td data-label="Initiator">
              <div class="initiator-cell">
                <div class="user-pill">
                  <div class="mini-avatar">
                    {{ (log.username || '?')[0].toUpperCase() }}
                  </div>
                  <span class="user-label">{{ log.username || 'system' }}</span>
                </div>
                <span class="meta-line">
                  <span class="actor-chip">{{ log.actor_type || 'system' }}</span>
                  <span v-if="log.ip" class="ip-label">{{ log.ip }}</span>
                </span>
              </div>
            </td>
            <td data-label="Category">
              <span class="category-pill">{{ log.category || 'system' }}</span>
            </td>
            <td data-label="Action">
              <span :class="['action-badge', getActionClass(log.action)]">
                {{ (log.action || '').toUpperCase() }}
              </span>
            </td>
            <td data-label="Resource">
              <code class="resource-code">{{ log.resource }}</code>
            </td>
            <td data-label="Status">
              <div :class="['status-indicator', formatAuditStatusClass(log.status)]">
                <span class="status-dot-mini"></span>
                {{ log.status }}
              </div>
            </td>
            <td class="message-cell" data-label="Details">
              <p class="truncate-msg" :title="log.message">{{ log.message }}</p>
              <span v-if="log.request_id" class="req-id-tag" :title="`Request ID: ${log.request_id}`">
                req:{{ log.request_id.slice(0, 8) }}
              </span>
            </td>
          </tr>
        </tbody>
        <tbody v-else>
          <tr>
            <td colspan="7">
              <div class="empty-state-wrapper">
                <div class="empty-state-content">
                  <div class="empty-icon-box">
                    <svg
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="1.5"
                    >
                      <path
                        d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"
                      ></path>
                      <polyline points="14 2 14 8 20 8"></polyline>
                      <line x1="16" y1="13" x2="8" y2="13"></line>
                      <line x1="16" y1="17" x2="8" y2="17"></line>
                    </svg>
                  </div>
                  <p v-if="loadingLogs" class="empty-text" role="status">Loading audit logs...</p>
                  <template v-else>
                  <h4 class="empty-title">No Audit Logs Found</h4>
                  <p class="empty-text">
                    We couldn't find any activity matching your current filters.
                  </p>
                  </template>
                  <button
                    v-if="hasFilters && !loadingLogs"
                    @click="resetFilters"
                    class="btn-secondary mini mt-4"
                    type="button"
                  >
                    Clear Filters
                  </button>
                </div>
              </div>
            </td>
          </tr>
        </tbody>
      </table>

      <div v-if="hasMore" class="load-more-bar">
        <button
          type="button"
          class="page-btn"
          :disabled="loadingMore"
          @click="loadMore"
        >
          {{ loadingMore ? 'Loading...' : 'Load more events' }}
        </button>
      </div>
    </div>

    <!-- DATE RANGE MODAL -->
    <Teleport to="body">
      <Transition name="modal-bounce">
        <div v-if="showDateModal" class="modal-overlay" role="presentation" @keydown="dateModalA11y.onKeydown">
          <div ref="dateDialogRef" class="modal-card wide-modal glass shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="audit-date-title" tabindex="-1">
            <div class="modal-card-header">
              <div class="header-content">
                <div class="header-icon">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <rect x="3" y="4" width="18" height="18" rx="2" ry="2"></rect>
                    <line x1="16" y1="2" x2="16" y2="6"></line>
                    <line x1="8" y1="2" x2="8" y2="6"></line>
                  </svg>
                </div>
                <div>
                  <h3 id="audit-date-title" class="modal-title">Time Filter</h3>
                  <p class="modal-subtitle">Narrow down logs by a specific window</p>
                </div>
              </div>
              <button type="button" class="close-btn" @click="closeDateModal" aria-label="Close">×</button>
            </div>

            <div class="modal-card-body">
              <div class="form-grid dual">
                <div class="input-group">
                  <label class="label-caps" for="audit-from">From</label>
                  <input id="audit-from" type="datetime-local" v-model="dateRange.from" class="premium-input" @input="dateError = ''" />
                </div>
                <div class="input-group">
                  <label class="label-caps" for="audit-to">To</label>
                  <input id="audit-to" type="datetime-local" v-model="dateRange.to" class="premium-input" @input="dateError = ''" />
                </div>
              </div>

              <div class="perm-section">
                <span class="label-caps mb-3">Quick Presets</span>
                <div class="preset-grid">
                  <button @click="setPreset('today')" class="preset-tag" type="button">Today</button>
                  <button @click="setPreset('yesterday')" class="preset-tag" type="button">Yesterday</button>
                  <button @click="setPreset('7d')" class="preset-tag" type="button">Last 7 Days</button>
                  <button @click="setPreset('30d')" class="preset-tag" type="button">Last 30 Days</button>
                </div>
              </div>
            </div>

            <div class="modal-card-footer">
              <p v-if="dateError" class="form-error" role="alert">{{ dateError }}</p>
              <button @click="clearDateRange" class="btn-secondary" type="button">Clear</button>
              <button @click="closeDateModal" class="btn-secondary" type="button">Cancel</button>
              <button @click="applyDateRange" class="btn-primary" type="button">Apply Window</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- AUDIT & SHELL RECORDING SETTINGS MODAL -->
    <Teleport to="body">
      <Transition name="modal-bounce">
        <div v-if="showSettingsModal" class="modal-overlay" role="presentation" @keydown="settingsModalA11y.onKeydown">
          <form ref="settingsDialogRef" class="modal-card wide-modal glass shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="audit-settings-title" tabindex="-1" novalidate @submit.prevent="saveAuditSettings">
            <div class="modal-card-header">
              <div>
                <h3 id="audit-settings-title" class="modal-title">Audit &amp; Shell Recording Settings</h3>
                <p class="modal-subtitle">Retention, forwarding, and shell recording controls</p>
              </div>
              <button type="button" class="close-btn" @click="closeSettingsModal" aria-label="Close">×</button>
            </div>

            <div class="modal-card-body settings-modal-body">
              <p v-if="settingsLoading" class="hint-line" role="status">Loading current settings...</p>
              <div v-if="settingsError" class="audit-error" role="alert">
                <span>{{ settingsError }}</span>
                <button v-if="!settingsLoaded" type="button" class="btn-secondary" @click="loadAuditSettings">Retry</button>
              </div>

              <div class="input-group">
                <label class="label-caps" for="audit-retention">Audit Retention (days, 0 = keep forever)</label>
                <input id="audit-retention" type="number" min="0" max="36500" step="1" v-model.number="auditSettings.retention_days" class="premium-input" :disabled="!settingsLoaded" />
              </div>

              <div class="input-group">
                <label class="label-caps" for="audit-shell-retention">Shell Recording Retention (days, 0 = keep forever)</label>
                <input id="audit-shell-retention" type="number" min="0" max="36500" step="1" v-model.number="auditSettings.shell_retention_days" class="premium-input" :disabled="!settingsLoaded" />
              </div>

              <div class="input-group">
                <label class="checkbox-row">
                  <input type="checkbox" v-model="auditSettings.shell_record_input" :disabled="!settingsLoaded" />
                  <span>Record interactive shell input (keystrokes)</span>
                </label>
                <p v-if="auditSettings.shell_record_input" class="input-warning">
                  Warning: enabling input recording captures typed passwords, tokens, and secrets in shell recordings.
                </p>
              </div>

              <div class="input-group">
                <label class="label-caps" for="audit-syslog">Syslog Target (optional, e.g. udp://logs.example.com:514)</label>
                <input id="audit-syslog" type="text" v-model="auditSettings.syslog_addr" class="premium-input" placeholder="udp://host:514 or tcp://host:6514" autocomplete="off" :disabled="!settingsLoaded" />
              </div>

              <div class="input-group">
                <label class="label-caps" for="audit-webhook">
                  Audit Webhook URL
                  <span v-if="auditSettings.has_webhook_url" class="configured-pill">Configured</span>
                </label>
                <input
                  id="audit-webhook"
                  type="url"
                  autocomplete="off"
                  :disabled="!settingsLoaded || auditSettings.clear_webhook_url"
                  v-model="auditSettings.webhook_url"
                  class="premium-input"
                  :placeholder="auditSettings.has_webhook_url ? 'Leave blank to keep existing URL' : 'https://siem.example.com/audit'"
                />
                <label v-if="auditSettings.has_webhook_url" class="checkbox-row mt-2">
                  <input type="checkbox" v-model="auditSettings.clear_webhook_url" />
                  <span>Clear stored webhook URL</span>
                </label>
              </div>
            </div>

            <div class="modal-card-footer">
              <button @click="closeSettingsModal" class="btn-secondary" type="button" :disabled="savingSettings">Cancel</button>
              <button class="btn-primary" type="submit" :disabled="savingSettings || !settingsLoaded">
                {{ savingSettings ? 'Saving...' : 'Save Settings' }}
              </button>
            </div>
          </form>
        </div>
      </Transition>
    </Teleport>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted } from "vue";
import { showToast } from "../utils/sharedState";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { useModalA11y } from "./ui/useModalA11y.js";
import { presetRange, localInputToISO, validateRange } from "./ui/dateRange.js";
import {
  AUDIT_CATEGORIES,
  AUDIT_ACTOR_TYPES,
  AUDIT_STATUSES,
  formatAuditStatusClass,
  buildAuditQueryParams,
} from "../features/audit/auditHelpers.js";

// The parent still passes the session token; requests authenticate through
// apiFetch, which always uses the freshest one.
defineProps({
  token: String,
  embedded: { type: Boolean, default: false },
});
const emit = defineEmits(["update-count"]);

let unmounted = false;
let logsSequence = 0;
let verifySequence = 0;

const auditLogs = ref([]);
const loadingLogs = ref(false);
const loadingMore = ref(false);
const exporting = ref(false);
const verifyingChain = ref(false);
const chainResult = ref(null);
const nextCursor = ref(0);
const hasMore = ref(false);

const logsError = ref("");
const showDateModal = ref(false);
const dateRange = ref({ from: "", to: "" });
const dateError = ref("");
const dateDialogRef = ref(null);
const settingsDialogRef = ref(null);

const showSettingsModal = ref(false);
const savingSettings = ref(false);
const settingsLoading = ref(false);
const settingsLoaded = ref(false);
const settingsError = ref("");
const auditSettings = reactive({
  retention_days: 400,
  shell_retention_days: 30,
  shell_record_input: false,
  syslog_addr: "",
  webhook_url: "",
  has_webhook_url: false,
  clear_webhook_url: false,
});

const filters = reactive({
  q: "",
  category: "",
  status: "",
  actorType: "",
  resource: "",
});

const dateLabel = computed(() => {
  if (!dateRange.value.from || !dateRange.value.to) return "Filter Date";
  const f = new Date(dateRange.value.from).toLocaleDateString([], { month: "short", day: "numeric" });
  const t = new Date(dateRange.value.to).toLocaleDateString([], { month: "short", day: "numeric" });
  return `${f} - ${t}`;
});

const hasFilters = computed(
  () =>
    Boolean(
      filters.q ||
        filters.category ||
        filters.status ||
        filters.actorType ||
        filters.resource ||
        dateRange.value.from ||
        dateRange.value.to,
    ),
);

const chainBadgeClass = computed(() => {
  if (verifyingChain.value || chainResult.value === null) return "is-neutral";
  return chainResult.value.valid ? "is-valid" : "is-broken";
});

const chainTooltip = computed(() => {
  if (!chainResult.value) return "Click to verify the audit SHA-256 hash chain";
  if (chainResult.value.valid) {
    return `Verified ${chainResult.value.checked} chained records. Head: ${chainResult.value.head_hash || "genesis"}`;
  }
  return `Broken at row #${chainResult.value.first_broken_id}: ${chainResult.value.reason}`;
});

const getActionClass = (action) => {
  const a = String(action || "").toLowerCase();
  if (a.includes("delete") || a.includes("stop") || a.includes("terminate") || a.includes("failed") || a.includes("wipe")) {
    return "action-danger";
  }
  if (a.includes("start") || a.includes("create") || a.includes("login")) return "action-success";
  if (a.includes("restart") || a.includes("update") || a.includes("toggle") || a.includes("sync")) return "action-warning";
  return "action-default";
};

function currentFilterPayload(cursor = 0) {
  let from = "";
  let to = "";
  if (dateRange.value.from && dateRange.value.to) {
    from = localInputToISO(dateRange.value.from);
    to = localInputToISO(dateRange.value.to, true);
  }
  return {
    paginated: true,
    q: filters.q,
    category: filters.category,
    status: filters.status,
    actorType: filters.actorType,
    resource: filters.resource,
    from,
    to,
    limit: 50,
    cursor: cursor > 0 ? cursor : undefined,
  };
}

// fetchAuditLogs loads the first page (or appends the next one). A newer call
// supersedes an older one still in flight, so a slow answer for outdated
// filters never overwrites the table.
const fetchAuditLogs = async (append = false) => {
  const seq = ++logsSequence;
  if (append) {
    loadingMore.value = true;
  } else {
    loadingLogs.value = true;
    loadingMore.value = false;
  }
  logsError.value = "";
  try {
    const qs = buildAuditQueryParams(currentFilterPayload(append ? nextCursor.value : 0)).toString();
    const res = await apiFetch(`/api/admin/audit?${qs}`);
    if (seq !== logsSequence || unmounted) return;
    if (!res.ok) {
      logsError.value = await getAPIError(res, "Failed to load audit logs");
      return;
    }
    const payload = await res.json();
    if (seq !== logsSequence || unmounted) return;
    const items = Array.isArray(payload) ? payload : payload.items || [];
    if (append) {
      auditLogs.value = [...auditLogs.value, ...items];
    } else {
      auditLogs.value = items;
    }
    hasMore.value = !Array.isArray(payload) && Boolean(payload.has_more);
    nextCursor.value = !Array.isArray(payload) ? Number(payload.next_cursor || 0) : 0;
    emit("update-count", auditLogs.value.length);
  } catch {
    if (seq === logsSequence && !unmounted) logsError.value = "Could not reach the server to load audit logs.";
  } finally {
    if (seq === logsSequence) {
      loadingLogs.value = false;
      loadingMore.value = false;
    }
  }
};
const applyFilters = () => {
  nextCursor.value = 0;
  fetchAuditLogs(false);
};

const selectCategory = (cat) => {
  filters.category = cat;
  applyFilters();
};

const loadMore = () => {
  if (!hasMore.value || !nextCursor.value) return;
  fetchAuditLogs(true);
};

const verifyChain = async () => {
  const seq = ++verifySequence;
  verifyingChain.value = true;
  try {
    const res = await apiFetch("/api/admin/audit/verify");
    if (seq !== verifySequence || unmounted) return;
    if (res.ok) {
      chainResult.value = await res.json();
    } else {
      showToast("Error", await getAPIError(res, "Failed to verify audit chain"), "error");
    }
  } catch {
    if (seq === verifySequence && !unmounted) showToast("Error", "Could not reach the server to verify the audit chain.", "error");
  } finally {
    if (seq === verifySequence) verifyingChain.value = false;
  }
};

const exportAudit = async (format) => {
  if (exporting.value) return;
  exporting.value = true;
  try {
    const params = buildAuditQueryParams({ ...currentFilterPayload(0), paginated: false });
    params.delete("paginated");
    params.delete("limit");
    params.delete("cursor");
    params.set("format", format);
    const res = await apiFetch(`/api/admin/audit/export?${params.toString()}`);
    if (!res.ok) {
      showToast("Error", await getAPIError(res, "Export failed"), "error");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `lighthouse-audit.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    showToast("Exported", `Audit log exported as ${format.toUpperCase()}.`, "success");
    fetchAuditLogs(false);
  } catch {
    showToast("Error", "Export failed.", "error");
  } finally {
    exporting.value = false;
  }
};

const loadAuditSettings = async () => {
  settingsLoading.value = true;
  settingsError.value = "";
  try {
    const res = await apiFetch("/api/admin/audit/settings");
    if (unmounted) return;
    if (!res.ok) {
      settingsError.value = await getAPIError(res, "Could not load the current settings.");
      return;
    }
    const data = await res.json();
    auditSettings.retention_days = data.retention_days ?? 400;
    auditSettings.shell_retention_days = data.shell_retention_days ?? 30;
    auditSettings.shell_record_input = Boolean(data.shell_record_input);
    auditSettings.syslog_addr = data.syslog_addr || "";
    auditSettings.has_webhook_url = Boolean(data.has_webhook_url);
    auditSettings.webhook_url = "";
    auditSettings.clear_webhook_url = false;
    settingsLoaded.value = true;
  } catch {
    if (!unmounted) settingsError.value = "Could not reach the server to load the current settings.";
  } finally {
    settingsLoading.value = false;
  }
};

const openSettingsModal = () => {
  settingsLoaded.value = false;
  settingsError.value = "";
  showSettingsModal.value = true;
  loadAuditSettings();
};

const validDays = (value) => Number.isInteger(value) && value >= 0 && value <= 36500;

const saveAuditSettings = async () => {
  if (savingSettings.value || !settingsLoaded.value) return;
  if (!validDays(auditSettings.retention_days) || !validDays(auditSettings.shell_retention_days)) {
    settingsError.value = "Retention must be a whole number of days between 0 and 36500.";
    return;
  }
  settingsError.value = "";
  savingSettings.value = true;
  try {
    const res = await apiFetch("/api/admin/audit/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        retention_days: auditSettings.retention_days,
        shell_retention_days: auditSettings.shell_retention_days,
        shell_record_input: auditSettings.shell_record_input,
        syslog_addr: auditSettings.syslog_addr.trim(),
        webhook_url: auditSettings.webhook_url.trim(),
        clear_webhook_url: auditSettings.clear_webhook_url,
      }),
    });
    if (!res.ok) {
      settingsError.value = await getAPIError(res, "Failed to update settings");
      return;
    }
    showSettingsModal.value = false;
    showToast("Saved", "Audit & shell settings updated.", "success");
    fetchAuditLogs(false);
  } catch {
    settingsError.value = "Network error. Please try again.";
  } finally {
    savingSettings.value = false;
  }
};
const setPreset = (type) => {
  const range = presetRange(type);
  if (range) {
    dateRange.value = range;
    dateError.value = "";
  }
};

const openDateModal = () => {
  dateError.value = "";
  showDateModal.value = true;
};

const clearDateRange = () => {
  dateRange.value = { from: "", to: "" };
  dateError.value = "";
};

const applyDateRange = () => {
  const problem = validateRange(dateRange.value.from, dateRange.value.to);
  if (problem) {
    dateError.value = problem;
    return;
  }
  showDateModal.value = false;
  applyFilters();
};
const resetFilters = () => {
  filters.q = "";
  filters.category = "";
  filters.status = "";
  filters.actorType = "";
  filters.resource = "";
  dateRange.value = { from: "", to: "" };
  applyFilters();
};

const formatAuditDate = (ts) => {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleDateString([], { month: "short", day: "numeric" });
};
const formatAuditTimeOnly = (ts) => {
  const d = new Date(ts);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
};

const closeDateModal = () => {
  showDateModal.value = false;
};
const closeSettingsModal = () => {
  if (savingSettings.value) return;
  showSettingsModal.value = false;
};
const dateModalA11y = useModalA11y(showDateModal, dateDialogRef, { onClose: closeDateModal });
const settingsModalA11y = useModalA11y(showSettingsModal, settingsDialogRef, { onClose: closeSettingsModal });

onMounted(() => {
  fetchAuditLogs(false);
  verifyChain();
});

onUnmounted(() => {
  unmounted = true;
});
</script>

<style scoped>
.audit-status-bar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
  margin-bottom: 0.85rem;
}

.audit-action-btns {
  display: flex;
  gap: 0.5rem;
  flex-wrap: wrap;
}

.chain-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.45rem 0.85rem;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 700;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  cursor: pointer;
}

.chain-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--text-mute);
}

.chain-badge.is-valid {
  border-color: rgba(var(--success-rgb), 0.35);
  background: rgba(var(--success-rgb), 0.08);
  color: var(--success);
}
.chain-badge.is-valid .chain-dot {
  background: var(--success);
}

.chain-badge.is-broken {
  border-color: rgba(var(--stop-rgb), 0.4);
  background: rgba(var(--stop-rgb), 0.1);
  color: var(--stop);
}
.chain-badge.is-broken .chain-dot {
  background: var(--stop);
}

.category-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
  margin-bottom: 0.85rem;
}

.cat-chip {
  padding: 0.3rem 0.7rem;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-dim);
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: capitalize;
  cursor: pointer;
}

.cat-chip.active {
  border-color: var(--accent);
  background: rgba(var(--accent-rgb), 0.15);
  color: var(--accent);
}

.audit-toolbar {
  display: flex;
  gap: 1rem;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 1rem;
  flex-wrap: wrap;
}

.search-box {
  flex: 1;
  min-width: 200px;
  display: flex;
  align-items: center;
  gap: 0.75rem;
  padding: 0.65rem 1rem;
  background: var(--bg-input);
  border: 1px solid var(--border);
  border-radius: 12px;
}

.search-box input {
  background: none;
  border: none;
  color: var(--text-main);
  font-size: 0.88rem;
  font-weight: 600;
  width: 100%;
}
.search-box input:focus {
  outline: none;
}

.filter-group {
  display: flex;
  gap: 0.5rem;
  align-items: center;
  flex-wrap: wrap;
}

.filter-select,
.filter-input-sm {
  padding: 0.55rem 0.75rem;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font-size: 0.8rem;
  font-weight: 600;
}

.filter-input-sm {
  width: 165px;
}

.premium-table-container {
  min-height: 460px;
  display: flex;
  flex-direction: column;
}

.audit-row:hover {
  background: rgba(var(--accent-rgb), 0.02);
}

.time-cell {
  display: flex;
  flex-direction: column;
  line-height: 1.2;
}

.date-part {
  font-size: 0.7rem;
  font-weight: 800;
  color: var(--text-mute);
  text-transform: uppercase;
}
.time-part {
  font-size: 0.85rem;
  font-weight: 700;
  font-family: "JetBrains Mono", monospace;
  color: var(--text-main);
}

.initiator-cell {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}

.meta-line {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.7rem;
  color: var(--text-mute);
}

.actor-chip {
  padding: 0.08rem 0.35rem;
  border-radius: 4px;
  background: var(--bg-input);
  border: 1px solid var(--border);
  font-weight: 700;
  text-transform: uppercase;
}

.category-pill {
  font-size: 0.7rem;
  font-weight: 700;
  text-transform: uppercase;
  padding: 0.2rem 0.45rem;
  border-radius: 6px;
  background: var(--bg-input);
  color: var(--text-dim);
}

.user-pill {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  background: var(--bg-subtle);
  padding: 0.25rem 0.6rem 0.25rem 0.25rem;
  border-radius: 8px;
  width: fit-content;
}

.mini-avatar {
  width: 20px;
  height: 20px;
  background: var(--accent);
  color: white;
  border-radius: 5px;
  font-size: 10px;
  font-weight: 900;
  display: flex;
  align-items: center;
  justify-content: center;
}

.user-label {
  font-size: 0.75rem;
  font-weight: 800;
}

.resource-code {
  font-family: "JetBrains Mono", monospace;
  font-size: 0.75rem;
  background: var(--bg-input);
  padding: 0.2rem 0.4rem;
  border-radius: 4px;
  color: var(--accent);
}

.status-indicator {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.75rem;
  font-weight: 800;
  text-transform: capitalize;
}

.status-dot-mini {
  width: 6px;
  height: 6px;
  border-radius: 50%;
}
.is-success {
  color: var(--success);
}
.is-success .status-dot-mini {
  background: var(--success);
  box-shadow: 0 0 8px var(--success);
}
.is-warning {
  color: var(--warning);
}
.is-warning .status-dot-mini {
  background: var(--warning);
  box-shadow: 0 0 8px var(--warning);
}
.is-error {
  color: var(--stop);
}
.is-error .status-dot-mini {
  background: var(--stop);
  box-shadow: 0 0 8px var(--stop);
}

.action-badge {
  font-size: 0.65rem;
  font-weight: 900;
  padding: 0.2rem 0.5rem;
  border-radius: 6px;
  border: 1px solid transparent;
}

.action-success {
  background: rgba(var(--success-rgb), 0.1);
  color: var(--success);
  border-color: rgba(var(--success-rgb), 0.2);
}
.action-danger {
  background: rgba(var(--stop-rgb), 0.1);
  color: var(--stop);
  border-color: rgba(var(--stop-rgb), 0.2);
}
.action-warning {
  background: rgba(var(--warning-rgb), 0.1);
  color: var(--warning);
  border-color: rgba(var(--warning-rgb), 0.2);
}
.action-default {
  background: var(--bg-input);
  color: var(--text-mute);
}

.message-cell {
  max-width: 260px;
}
.truncate-msg {
  font-size: 0.75rem;
  color: var(--text-mute);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin: 0;
}

.req-id-tag {
  display: inline-block;
  margin-top: 0.15rem;
  font-family: "JetBrains Mono", monospace;
  font-size: 0.65rem;
  color: var(--text-dim);
}

.load-more-bar {
  display: flex;
  justify-content: center;
  padding: 1rem;
}

.settings-modal-body {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}

.checkbox-row {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.85rem;
  font-weight: 600;
  cursor: pointer;
}

.input-warning {
  margin: 0.4rem 0 0;
  padding: 0.5rem 0.75rem;
  border-radius: 8px;
  background: rgba(var(--warning-rgb), 0.12);
  color: var(--warning);
  font-size: 0.78rem;
  font-weight: 600;
}

.configured-pill {
  margin-left: 0.5rem;
  padding: 0.1rem 0.45rem;
  border-radius: 999px;
  background: rgba(var(--success-rgb), 0.15);
  color: var(--success);
  font-size: 0.65rem;
}

.preset-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 0.75rem;
}

.preset-tag {
  background: var(--bg-input);
  border: 1px solid var(--border);
  color: var(--text-main);
  padding: 0.6rem;
  border-radius: 10px;
  font-size: 0.8rem;
  font-weight: 700;
  cursor: pointer;
  transition: all 0.2s;
}

.preset-tag:hover {
  background: var(--bg-subtle);
  border-color: var(--accent);
  color: var(--accent);
}

.modal-overlay {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.75);
  backdrop-filter: blur(10px);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 5000;
  padding: 1rem;
}

.modal-card {
  width: 100%;
  max-width: 550px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 24px;
  overflow: hidden;
}

.modal-card-header {
  padding: 1.5rem 2rem;
  display: flex;
  justify-content: space-between;
  border-bottom: 1px solid var(--border);
}
.header-content {
  display: flex;
  gap: 1rem;
  align-items: center;
}
.header-icon {
  width: 42px;
  height: 42px;
  background: var(--bg-subtle);
  color: var(--accent);
  border-radius: 12px;
  display: flex;
  align-items: center;
  justify-content: center;
}
.modal-title {
  font-size: 1.1rem;
  font-weight: 800;
  color: var(--text-main);
  margin: 0;
}
.modal-subtitle {
  font-size: 0.8rem;
  color: var(--text-mute);
  margin: 0;
}
.close-btn {
  background: none;
  border: none;
  color: var(--text-mute);
  font-size: 1.5rem;
  cursor: pointer;
}

.modal-card-body {
  padding: 1.5rem 2rem;
}
.modal-card-footer {
  padding: 1.5rem 2rem;
  border-top: 1px solid var(--border);
  display: flex;
  gap: 1rem;
  justify-content: flex-end;
}

.label-caps {
  display: block;
  text-transform: uppercase;
  font-size: 0.7rem;
  font-weight: 800;
  color: var(--text-mute);
  margin-bottom: 0.5rem;
}
.premium-input {
  width: 100%;
  background: var(--bg-input);
  border: 2px solid var(--border);
  border-radius: 12px;
  padding: 0.75rem 1rem;
  color: var(--text-main);
  font-family: inherit;
}

.btn-primary {
  background: var(--accent);
  color: white;
  border: none;
  padding: 0.75rem 1.5rem;
  border-radius: 12px;
  font-weight: 700;
  cursor: pointer;
}
.btn-secondary {
  background: var(--bg-subtle);
  color: var(--text-main);
  border: none;
  padding: 0.75rem 1.5rem;
  border-radius: 12px;
  font-weight: 700;
  cursor: pointer;
}

.empty-state-wrapper {
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 320px;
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
.empty-title {
  font-size: 1.2rem;
  font-weight: 800;
  color: var(--text-main);
  margin-bottom: 0.5rem;
}
.empty-text {
  font-size: 0.85rem;
  color: var(--text-mute);
  max-width: 260px;
  line-height: 1.6;
}

.rotating {
  animation: spin 1s linear infinite;
}
@keyframes spin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}

.modal-bounce-enter-active {
  animation: bounce 0.4s cubic-bezier(0.34, 1.56, 0.64, 1);
}
@keyframes bounce {
  from { opacity: 0; transform: scale(0.9); }
  to { opacity: 1; transform: scale(1); }
}

.audit-error,
.form-error {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--error);
  font-size: 0.85rem;
  font-weight: 600;
  overflow-wrap: anywhere;
}

.audit-error {
  justify-content: space-between;
  padding: 0.75rem 1rem;
  margin-bottom: 1rem;
  border: 1px solid var(--error);
  border-radius: 12px;
  background: rgba(var(--error-rgb), 0.08);
}

.form-error {
  margin-right: auto;
}

.hint-line {
  font-size: 0.8rem;
  color: var(--text-mute);
}

.modal-card {
  max-height: calc(100vh - 2rem);
  overflow-y: auto;
}

.btn-primary:disabled,
.btn-secondary:disabled,
.page-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.search-box:focus-within,
.premium-input:focus {
  border-color: var(--accent);
  outline: none;
}

@media (max-width: 640px) {
  .modal-card-header,
  .modal-card-body,
  .modal-card-footer {
    padding: 1rem;
  }
  .modal-card-footer {
    flex-wrap: wrap;
  }
  .filter-input-sm,
  .filter-select {
    flex: 1 1 140px;
    width: auto;
  }
}
</style>
