<template>
  <div class="nodes-view animate-fade-in">
    <section class="nodes-hero">
      <div>
        <span class="hero-eyebrow">Cluster topology</span>
        <h1>Nodes</h1>
        <p>Enrol spokes with per-node tokens, manage labels and maintenance windows, and monitor fleet posture.</p>
      </div>
      <div class="hero-actions">
        <button class="page-btn primary" type="button" @click="openEnrolModal">
          <AppIcon name="plus" :size="15" />
          Enrol a node
        </button>
        <button class="page-btn" type="button" :disabled="loading" @click="fetchAll">
          <AppIcon name="refresh" :size="15" :class="{ spinning: loading }" />
          Refresh
        </button>
      </div>
    </section>

    <section v-if="postureFindings.length > 0" class="posture-notices" aria-label="Fleet security posture">
      <div
        v-for="finding in postureFindings"
        :key="finding.code"
        :class="['posture-banner', finding.severity === 'warn' ? 'warn' : 'info']"
      >
        <span class="posture-icon">
          <AppIcon :name="finding.severity === 'warn' ? 'alert' : 'info'" :size="18" />
        </span>
        <div class="posture-copy">
          <strong>{{ findingTitle(finding.code) }}</strong>
          <p>{{ finding.message }}</p>
          <div v-if="finding.nodes?.length" class="posture-nodes">
            <span v-for="n in finding.nodes" :key="n" class="mini-chip">{{ n }}</span>
          </div>
        </div>
      </div>
    </section>

    <section class="node-summary" aria-label="Node summary">
      <div>
        <span>Known nodes</span>
        <strong>{{ summary.total }}</strong>
      </div>
      <div>
        <span>Connected</span>
        <strong class="success-text">{{ summary.connected }}</strong>
      </div>
      <div>
        <span>Offline</span>
        <strong :class="{ 'error-text': summary.offline > 0 }">{{ summary.offline }}</strong>
      </div>
      <div>
        <span>Maintenance</span>
        <strong :class="{ 'warn-text': summary.maintenance > 0 }">{{ summary.maintenance }}</strong>
      </div>
      <div>
        <span>Workloads</span>
        <strong>{{ summary.workloads }}</strong>
      </div>
    </section>

    <section class="nodes-toolbar" aria-label="Filter nodes">
      <div class="filter-field search-field">
        <AppIcon name="search" :size="15" />
        <input
          v-model="searchQuery"
          type="text"
          placeholder="Search node id, display name, IP, version..."
          aria-label="Search nodes"
        />
      </div>

      <div class="filter-field">
        <label class="sr-only" for="label-filter-input">Filter by label</label>
        <input
          id="label-filter-input"
          v-model="labelFilter"
          type="text"
          list="known-node-labels"
          placeholder="Filter by label (e.g. env=prod)"
          aria-label="Filter by label"
        />
        <datalist id="known-node-labels">
          <option v-for="lbl in availableLabels" :key="lbl" :value="lbl" />
        </datalist>
      </div>

      <div class="status-pills" role="group" aria-label="Status filter">
        <button
          v-for="opt in statusOptions"
          :key="opt.value"
          type="button"
          :class="['status-pill', { active: statusFilter === opt.value }]"
          @click="statusFilter = opt.value"
        >
          {{ opt.label }}
        </button>
      </div>

      <button
        v-if="hasActiveFilters"
        type="button"
        class="clear-filter-btn"
        @click="clearFilters"
      >
        Clear filters
      </button>
    </section>

    <div v-if="availableLabels.length > 0" class="label-quick-bar">
      <span class="quick-bar-label">Labels:</span>
      <button
        v-for="lbl in availableLabels"
        :key="lbl"
        type="button"
        :class="['label-chip', { active: labelFilter === lbl }]"
        @click="labelFilter = labelFilter === lbl ? '' : lbl"
      >
        {{ lbl }}
      </button>
    </div>

    <section class="nodes-table-wrap">
      <table class="premium-table nodes-table">
        <thead>
          <tr>
            <th>Node</th>
            <th>Status &amp; Auth</th>
            <th>Version</th>
            <th>Labels</th>
            <th>Workloads</th>
            <th>Last seen</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody v-if="loading && nodes.length === 0">
          <tr><td colspan="7"><div class="loading-row">Loading topology...</div></td></tr>
        </tbody>
        <tbody v-else-if="filteredNodes.length === 0">
          <tr><td colspan="7"><div class="loading-row">No nodes match the current filter.</div></td></tr>
        </tbody>
        <tbody v-else>
          <tr v-for="node in filteredNodes" :key="node.id" :class="{ 'row-maintenance': node.maintenance }">
            <td data-label="Node">
              <div class="node-name">
                <span class="node-icon"><AppIcon name="server" /></span>
                <div>
                  <div class="node-title-row">
                    <strong>{{ node.display_name || node.id || "local" }}</strong>
                    <span class="role-badge">{{ node.role }}</span>
                  </div>
                  <span v-if="node.display_name" class="node-sub">{{ node.id }}</span>
                  <span v-else-if="node.id === sharedState.localNodeId" class="node-sub">Current control plane</span>
                  <span v-if="node.last_ip" class="node-sub">{{ node.last_ip }}</span>
                </div>
              </div>
            </td>
            <td data-label="Status & Auth">
              <div class="status-stack">
                <span :class="['node-status', node.connected ? 'online' : 'offline']">
                  <span class="status-dot"></span>{{ node.connected ? "Connected" : "Offline" }}
                </span>
                <span v-if="node.maintenance" class="badge badge-warning">Maintenance</span>
                <span
                  v-if="authBadge(node)"
                  :class="['badge', authBadge(node).tone === 'warning' ? 'badge-warning' : 'badge-success']"
                  :title="authBadge(node).title"
                >
                  {{ authBadge(node).label }}
                </span>
              </div>
            </td>
            <td data-label="Version">
              <div class="version-cell">
                <span class="mono-text">{{ node.version || (node.role === "hub" ? "—" : "legacy") }}</span>
                <div v-if="policyItems(node.policy).length" class="policy-list" title="Spoke-side action policy">
                  <span
                    v-for="item in policyItems(node.policy)"
                    :key="item.action"
                    :class="['policy-pill', item.allowed ? 'allow' : 'deny']"
                  >
                    {{ item.action }}
                  </span>
                </div>
              </div>
            </td>
            <td data-label="Labels">
              <div v-if="entriesFor(node.labels).length" class="label-list">
                <button
                  v-for="entry in entriesFor(node.labels)"
                  :key="entry.key"
                  type="button"
                  class="label-chip small"
                  @click="labelFilter = entry.value === '' ? entry.key : `${entry.key}=${entry.value}`"
                >
                  {{ entry.value === "" ? entry.key : `${entry.key}=${entry.value}` }}
                </button>
              </div>
              <span v-else class="muted-text">No labels</span>
            </td>
            <td data-label="Workloads">{{ node.container_count }}</td>
            <td data-label="Last seen">{{ formatLastSeen(node) }}</td>
            <td data-label="Actions">
              <div v-if="node.role !== 'hub'" class="row-actions">
                <button
                  type="button"
                  :class="['action-btn', node.maintenance ? 'active-maint' : '']"
                  :disabled="busyNodeId === node.id"
                  :title="node.maintenance ? 'Exit maintenance mode' : 'Enter maintenance mode'"
                  @click="toggleMaintenance(node)"
                >
                  {{ node.maintenance ? "End maint." : "Maintenance" }}
                </button>
                <button
                  type="button"
                  class="action-btn"
                  :disabled="busyNodeId === node.id"
                  @click="openEditNodeModal(node)"
                >
                  Edit
                </button>
                <button
                  v-if="!node.connected"
                  type="button"
                  class="action-btn danger"
                  :disabled="busyNodeId === node.id"
                  title="Remove offline node from the registry"
                  @click="forgetNode(node)"
                >
                  <AppIcon name="trash" :size="13" />
                  Remove
                </button>
              </div>
              <span v-else class="muted-text">Hub</span>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-if="error" class="nodes-error" role="alert">{{ error }}</p>
    </section>

    <section class="tokens-panel" aria-label="Enrolment tokens">
      <div class="panel-header">
        <div>
          <h2>Enrolment tokens</h2>
          <p>Per-node credentials bound to a single node identity. Secrets are shown only at creation.</p>
        </div>
        <button class="page-btn" type="button" @click="openEnrolModal">
          <AppIcon name="plus" :size="14" />
          Issue token
        </button>
      </div>

      <div class="nodes-table-wrap">
        <table class="premium-table tokens-table">
          <thead>
            <tr>
              <th>Node</th>
              <th>Prefix</th>
              <th>Status</th>
              <th>Note</th>
              <th>Last used</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody v-if="tokens.length === 0">
            <tr>
              <td colspan="7"><div class="loading-row">No per-node enrolment tokens issued yet.</div></td>
            </tr>
          </tbody>
          <tbody v-else>
            <tr v-for="tok in tokens" :key="tok.id">
              <td data-label="Node">
                <strong>{{ tok.node_name }}</strong>
              </td>
              <td data-label="Prefix">
                <code class="mono-text">{{ tok.prefix }}...</code>
              </td>
              <td data-label="Status">
                <div class="status-stack">
                  <span :class="['badge', tok.status === 'active' ? 'badge-success' : 'badge-error']">
                    {{ tok.status }}
                  </span>
                  <span v-if="tok.connected" class="badge badge-dim">In use</span>
                </div>
              </td>
              <td data-label="Note">{{ tok.note || "—" }}</td>
              <td data-label="Last used">
                <span v-if="tok.last_used_at">{{ formatDate(tok.last_used_at) }}</span>
                <span v-else class="muted-text">Never</span>
                <div v-if="tok.last_ip" class="node-sub">{{ tok.last_ip }}</div>
              </td>
              <td data-label="Created">
                <span>{{ formatDate(tok.created_at) }}</span>
                <div v-if="tok.created_by" class="node-sub">by {{ tok.created_by }}</div>
              </td>
              <td data-label="Actions">
                <button
                  type="button"
                  :class="['action-btn', 'danger']"
                  :disabled="busyTokenId === tok.id"
                  @click="revokeOrDeleteToken(tok)"
                >
                  {{ tok.status === "revoked" ? "Delete" : "Revoke" }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Enrol a node modal -->
    <div v-if="enrolModal.open" class="modal-overlay" @click.self="dismissEnrolModal">
      <div ref="enrolRef" class="modal-content fleet-modal" role="dialog" aria-modal="true" aria-labelledby="enrol-modal-title">
        <div class="modal-header">
          <h3 id="enrol-modal-title">Enrol a node</h3>
          <p>Issue a per-node token bound to one spoke identity.</p>
        </div>

        <form v-if="!enrolModal.createdToken" class="modal-form" @submit.prevent="submitEnrol">
          <label class="field-label">
            <span>Node name</span>
            <input
              v-model="enrolModal.nodeName"
              type="text"
              placeholder="e.g. edge-eu-1"
              autocomplete="off"
              required
            />
          </label>
          <label class="field-label">
            <span>Note (optional)</span>
            <input
              v-model="enrolModal.note"
              type="text"
              placeholder="e.g. Hetzner Falkenstein rack 4"
              maxlength="200"
            />
          </label>
          <p v-if="enrolModal.error" class="form-error" role="alert">{{ enrolModal.error }}</p>
          <div class="modal-actions">
            <button type="button" class="modal-btn cancel" :disabled="enrolModal.submitting" @click="closeEnrolModal">Cancel</button>
            <button type="submit" class="modal-btn confirm" :disabled="enrolModal.submitting">
              {{ enrolModal.submitting ? "Issuing..." : "Create token" }}
            </button>
          </div>
        </form>

        <div v-else class="enrol-result">
          <div class="one-time-warning">
            <AppIcon name="lock" :size="16" />
            <div>
              <strong>Copy this token now — it will never be shown again.</strong>
              <p>Issued for node <code>{{ enrolModal.createdToken.node_name }}</code>.</p>
            </div>
          </div>

          <div class="token-box">
            <code class="selectable">{{ enrolModal.createdToken.token }}</code>
            <button type="button" class="action-btn" @click="copyText(enrolModal.createdToken.token, 'Token')">
              <AppIcon name="copy" :size="13" />
              Copy
            </button>
          </div>

          <label class="field-label">
            <span>Hub URL (reachable from the spoke)</span>
            <input v-model="enrolModal.hubUrl" type="text" placeholder="https://hub.example.com" />
          </label>

          <div class="snippet-tabs">
            <button
              type="button"
              :class="['status-pill', { active: enrolModal.snippetTab === 'docker' }]"
              @click="enrolModal.snippetTab = 'docker'"
            >
              docker run
            </button>
            <button
              type="button"
              :class="['status-pill', { active: enrolModal.snippetTab === 'compose' }]"
              @click="enrolModal.snippetTab = 'compose'"
            >
              docker-compose.yml
            </button>
          </div>

          <p v-if="snippets.insecureWs" class="insecure-hint">
            Note: <code>http://</code> sends credentials unencrypted, so <code>HUB_ALLOW_INSECURE_WS=true</code> is included. Prefer <code>https://</code> in production.
          </p>

          <div class="snippet-box">
            <pre class="selectable"><code>{{ activeSnippet }}</code></pre>
            <button
              type="button"
              class="action-btn copy-snippet-btn"
              @click="copyText(activeSnippet, enrolModal.snippetTab === 'docker' ? 'docker run command' : 'Compose snippet')"
            >
              <AppIcon name="copy" :size="13" />
              Copy
            </button>
          </div>

          <div class="modal-actions">
            <button type="button" class="modal-btn confirm" @click="closeEnrolModal">Done</button>
          </div>
        </div>
      </div>
    </div>

    <!-- Edit node modal -->
    <div v-if="editModal.open" class="modal-overlay" @click.self="closeEditNodeModal">
      <div ref="editRef" class="modal-content fleet-modal" role="dialog" aria-modal="true" aria-labelledby="edit-node-title">
        <div class="modal-header">
          <h3 id="edit-node-title">Edit node {{ editModal.nodeId }}</h3>
          <p>Update operator labels, display name, or maintenance mode.</p>
        </div>

        <form class="modal-form" @submit.prevent="submitEditNode">
          <label class="field-label">
            <span>Display name</span>
            <input v-model="editModal.displayName" type="text" maxlength="64" placeholder="Optional friendly name" />
          </label>
          <label class="field-label">
            <span>Labels (comma-separated key=value)</span>
            <input v-model="editModal.labelsText" type="text" placeholder="env=prod, region=eu-central" />
          </label>
          <label class="checkbox-row">
            <input v-model="editModal.maintenance" type="checkbox" />
            <span>Maintenance mode (exclude from fleet rolling restarts and suppress alerts)</span>
          </label>
          <p v-if="editModal.error" class="form-error" role="alert">{{ editModal.error }}</p>
          <div class="modal-actions">
            <button type="button" class="modal-btn cancel" :disabled="editModal.submitting" @click="closeEditNodeModal">Cancel</button>
            <button type="submit" class="modal-btn confirm" :disabled="editModal.submitting">
              {{ editModal.submitting ? "Saving..." : "Save changes" }}
            </button>
          </div>
        </form>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from "vue";
import AppIcon from "../components/AppIcon.vue";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { sharedState, showToast } from "../utils/sharedState";
import { confirmDialog } from "../components/ui/useConfirm.js";
import { useModalA11y } from "../composables/useModalA11y";
import {
  buildSpokeSnippets,
  collectNodeLabels,
  filterNodes,
  formatLabelsText,
  formatLastSeen,
  labelEntries,
  nodeAuthBadge,
  parseLabelsInput,
  spokePolicySummary,
  summarizeNodes,
  validateDisplayName,
  validateNodeName,
  validateNote,
} from "../features/fleet/nodesLogic";

const nodes = ref([]);
const tokens = ref([]);
const posture = ref(null);
const loading = ref(true);
const error = ref("");
const searchQuery = ref("");
const labelFilter = ref("");
const statusFilter = ref("all");
const busyNodeId = ref("");
const busyTokenId = ref(0);
const enrolRef = ref(null);
const editRef = ref(null);
let refreshTimer = null;
let fetchSeq = 0;
let disposed = false;

const statusOptions = [
  { value: "all", label: "All" },
  { value: "online", label: "Connected" },
  { value: "offline", label: "Offline" },
  { value: "maintenance", label: "Maintenance" },
];

const enrolModal = reactive({
  open: false,
  nodeName: "",
  note: "",
  error: "",
  submitting: false,
  createdToken: null,
  hubUrl: typeof window !== "undefined" ? window.location.origin : "",
  snippetTab: "docker",
});

const editModal = reactive({
  open: false,
  nodeId: "",
  displayName: "",
  labelsText: "",
  maintenance: false,
  error: "",
  submitting: false,
});

const summary = computed(() => summarizeNodes(nodes.value));
const availableLabels = computed(() => collectNodeLabels(nodes.value));
const filteredNodes = computed(() =>
  filterNodes(nodes.value, {
    label: labelFilter.value,
    search: searchQuery.value,
    status: statusFilter.value,
  })
);
const hasActiveFilters = computed(
  () => Boolean(searchQuery.value.trim() || labelFilter.value.trim() || statusFilter.value !== "all")
);
const postureFindings = computed(() => posture.value?.findings || []);

const snippets = computed(() =>
  buildSpokeSnippets({
    nodeName: enrolModal.createdToken?.node_name || enrolModal.nodeName,
    token: enrolModal.createdToken?.token || "",
    hubUrl: enrolModal.hubUrl,
  })
);
const activeSnippet = computed(() =>
  enrolModal.snippetTab === "compose" ? snippets.value.compose : snippets.value.dockerRun
);

function clearFilters() {
  searchQuery.value = "";
  labelFilter.value = "";
  statusFilter.value = "all";
}

function entriesFor(labels) {
  return labelEntries(labels);
}

function authBadge(node) {
  return nodeAuthBadge(node);
}

function policyItems(policy) {
  return spokePolicySummary(policy);
}

function findingTitle(code) {
  switch (code) {
    case "shared_token_in_use":
      return "Shared HUB_TOKEN in use";
    case "shared_token_still_accepted":
      return "Shared HUB_TOKEN still accepted";
    case "older_spokes":
      return "Older spokes connected";
    default:
      return "Fleet security notice";
  }
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970) return "—";
  return d.toLocaleString();
}

async function fetchAll(options = {}) {
  // Background refreshes keep the current rows on screen instead of flashing a spinner.
  const silent = options?.silent === true;
  const seq = ++fetchSeq;
  if (!silent) loading.value = true;
  try {
    const [nodesRes, tokensRes, postureRes] = await Promise.all([
      apiFetch("/api/admin/nodes"),
      apiFetch("/api/admin/nodes/tokens"),
      apiFetch("/api/admin/nodes/posture"),
    ]);
    if (seq !== fetchSeq || disposed) return;
    if (!nodesRes.ok) throw new Error(await getAPIError(nodesRes, "Unable to load node topology"));
    const nodeData = await nodesRes.json();
    const tokenData = tokensRes.ok ? await tokensRes.json() : null;
    const postureData = postureRes.ok ? await postureRes.json() : null;
    if (seq !== fetchSeq || disposed) return;
    nodes.value = Array.isArray(nodeData) ? nodeData : [];
    if (tokenData) tokens.value = Array.isArray(tokenData) ? tokenData : [];
    if (postureData) posture.value = postureData;
    error.value = "";
  } catch (fetchError) {
    if (seq !== fetchSeq || disposed) return;
    error.value = fetchError.message || "Unable to load node topology";
  } finally {
    if (seq === fetchSeq) loading.value = false;
  }
}

function openEnrolModal() {
  enrolModal.open = true;
  enrolModal.nodeName = "";
  enrolModal.note = "";
  enrolModal.error = "";
  enrolModal.submitting = false;
  enrolModal.createdToken = null;
  enrolModal.hubUrl = typeof window !== "undefined" ? window.location.origin : "";
  enrolModal.snippetTab = "docker";
}

// The one-time token is gone once the dialog closes, so after it is issued the
// dialog only closes through its Done button.
function dismissEnrolModal() {
  if (enrolModal.submitting || enrolModal.createdToken) return;
  closeEnrolModal();
}

function closeEnrolModal() {
  enrolModal.open = false;
  enrolModal.createdToken = null;
}

async function submitEnrol() {
  if (enrolModal.submitting) return;
  const nameErr = validateNodeName(enrolModal.nodeName, sharedState.localNodeId);
  if (nameErr) {
    enrolModal.error = nameErr;
    return;
  }
  const noteErr = validateNote(enrolModal.note);
  if (noteErr) {
    enrolModal.error = noteErr;
    return;
  }
  enrolModal.submitting = true;
  enrolModal.error = "";
  try {
    const res = await apiFetch("/api/admin/nodes/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_name: enrolModal.nodeName.trim(),
        note: enrolModal.note.trim(),
      }),
    });
    if (!res.ok) {
      enrolModal.error = await getAPIError(res, "Failed to issue token");
      return;
    }
    enrolModal.createdToken = await res.json();
    showToast("Enrolment token issued", `Created token for ${enrolModal.createdToken.node_name}.`, "success");
    fetchAll({ silent: true });
  } catch (err) {
    enrolModal.error = "Failed to issue token. The server could not be reached.";
  } finally {
    enrolModal.submitting = false;
  }
}

async function revokeOrDeleteToken(tok) {
  if (busyTokenId.value) return;
  const deleting = tok.status === "revoked";
  const confirmed = await confirmDialog({
    title: deleting ? "Delete token" : "Revoke token",
    message: deleting
      ? `Delete the revoked token for ${tok.node_name}?`
      : `Revoke the enrolment token for ${tok.node_name}? A spoke using it will be disconnected and unable to reconnect.`,
    confirmText: deleting ? "Delete" : "Revoke",
    variant: "danger",
  });
  if (!confirmed) return;
  busyTokenId.value = tok.id;
  try {
    const res = await apiFetch(`/api/admin/nodes/tokens/${encodeURIComponent(tok.id)}`, { method: "DELETE" });
    if (!res.ok) {
      showToast("Token update failed", await getAPIError(res, "Could not update token"), "error");
      return;
    }
    const payload = await res.json().catch(() => ({}));
    showToast(
      payload.status === "removed" ? "Token removed" : "Token revoked",
      `${tok.node_name} token ${payload.status || (deleting ? "removed" : "revoked")}.`,
      "success"
    );
    await fetchAll({ silent: true });
  } catch (err) {
    showToast("Token update failed", "The server could not be reached.", "error");
  } finally {
    busyTokenId.value = 0;
  }
}

async function toggleMaintenance(node) {
  if (busyNodeId.value) return;
  busyNodeId.value = node.id;
  try {
    const nextState = !node.maintenance;
    const res = await apiFetch(`/api/admin/nodes/${encodeURIComponent(node.id)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ maintenance: nextState }),
    });
    if (!res.ok) {
      showToast("Update failed", await getAPIError(res, "Could not toggle maintenance"), "error");
      return;
    }
    showToast(
      nextState ? "Maintenance enabled" : "Maintenance disabled",
      `Node ${node.id} ${nextState ? "entered" : "exited"} maintenance mode.`,
      "success"
    );
    await fetchAll({ silent: true });
  } catch (err) {
    showToast("Update failed", "The server could not be reached.", "error");
  } finally {
    busyNodeId.value = "";
  }
}

function openEditNodeModal(node) {
  editModal.open = true;
  editModal.nodeId = node.id;
  editModal.displayName = node.display_name || "";
  editModal.labelsText = formatLabelsText(node.labels);
  editModal.maintenance = Boolean(node.maintenance);
  editModal.error = "";
  editModal.submitting = false;
}

function closeEditNodeModal() {
  if (editModal.submitting) return;
  editModal.open = false;
}

async function submitEditNode() {
  if (editModal.submitting) return;
  const dnErr = validateDisplayName(editModal.displayName);
  if (dnErr) {
    editModal.error = dnErr;
    return;
  }
  const parsed = parseLabelsInput(editModal.labelsText);
  if (parsed.error) {
    editModal.error = parsed.error;
    return;
  }
  editModal.submitting = true;
  editModal.error = "";
  try {
    const res = await apiFetch(`/api/admin/nodes/${encodeURIComponent(editModal.nodeId)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        display_name: editModal.displayName.trim(),
        labels: parsed.labels,
        maintenance: editModal.maintenance,
      }),
    });
    if (!res.ok) {
      editModal.error = await getAPIError(res, "Failed to update node");
      return;
    }
    showToast("Node updated", `Saved settings for ${editModal.nodeId}.`, "success");
    editModal.submitting = false;
    closeEditNodeModal();
    await fetchAll({ silent: true });
  } catch (err) {
    editModal.error = "Failed to update node. The server could not be reached.";
  } finally {
    editModal.submitting = false;
  }
}

async function forgetNode(node) {
  if (busyNodeId.value) return;
  const confirmed = await confirmDialog({
    title: "Remove node",
    message: `Remove offline node ${node.display_name || node.id} from the registry? It can enrol again later with a valid token.`,
    confirmText: "Remove",
    variant: "danger",
  });
  if (!confirmed) return;
  busyNodeId.value = node.id;
  try {
    const res = await apiFetch(`/api/admin/nodes/${encodeURIComponent(node.id)}`, {
      method: "DELETE",
    });
    if (!res.ok) {
      showToast("Remove failed", await getAPIError(res, "Could not remove node"), "error");
      return;
    }
    showToast("Node removed", `Removed offline node ${node.id} from the registry.`, "success");
    await fetchAll({ silent: true });
  } catch (err) {
    showToast("Remove failed", "The server could not be reached.", "error");
  } finally {
    busyNodeId.value = "";
  }
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast("Copied", `${label} copied to clipboard.`, "success");
  } catch {
    showToast("Copy failed", "Select and copy the text manually.", "warning");
  }
}

useModalA11y(() => enrolModal.open, enrolRef, dismissEnrolModal);
useModalA11y(() => editModal.open, editRef, closeEditNodeModal);

onMounted(() => {
  fetchAll();
  refreshTimer = setInterval(() => {
    if (!document.hidden) fetchAll({ silent: true });
  }, 10000);
});

onUnmounted(() => {
  disposed = true;
  if (refreshTimer) clearInterval(refreshTimer);
});
</script>

<style scoped>
.nodes-view {
  display: flex;
  flex-direction: column;
  gap: 1.15rem;
  padding-bottom: 2rem;
}

.nodes-hero {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 1rem;
  padding: 1.5rem 1.75rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-xl);
  background: var(--bg-card);
}

.hero-eyebrow {
  color: var(--accent);
  font-size: 0.72rem;
  font-weight: 800;
  text-transform: uppercase;
}

.nodes-hero h1 {
  margin: 0.35rem 0;
  color: var(--text-main);
  font-size: 1.75rem;
}

.nodes-hero p {
  margin: 0;
  color: var(--text-dim);
}

.hero-actions {
  display: flex;
  gap: 0.6rem;
  flex-wrap: wrap;
}

.posture-notices {
  display: flex;
  flex-direction: column;
  gap: 0.65rem;
}

.posture-banner {
  display: flex;
  align-items: flex-start;
  gap: 0.85rem;
  padding: 0.95rem 1.15rem;
  border-radius: var(--radius-lg);
  border: 1px solid var(--border);
  background: var(--bg-card);
}

.posture-banner.warn {
  border-color: rgba(var(--warning-rgb), 0.45);
  background: rgba(var(--warning-rgb), 0.08);
}

.posture-banner.info {
  border-color: rgba(var(--accent-rgb), 0.35);
  background: rgba(var(--accent-rgb), 0.06);
}

.posture-icon {
  margin-top: 0.1rem;
  color: var(--warning);
}

.posture-banner.info .posture-icon {
  color: var(--accent);
}

.posture-copy strong {
  display: block;
  color: var(--text-main);
  font-size: 0.88rem;
  margin-bottom: 0.2rem;
}

.posture-copy p {
  color: var(--text-dim);
  font-size: 0.8rem;
}

.posture-nodes {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
  margin-top: 0.45rem;
}

.mini-chip {
  padding: 0.15rem 0.45rem;
  border-radius: 6px;
  background: var(--bg-input);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.7rem;
  color: var(--text-main);
}

.node-summary {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  background: var(--bg-card);
}

.node-summary > div {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
  padding: 1rem 1.25rem;
  border-right: 1px solid var(--border);
}

.node-summary > div:last-child { border-right: 0; }
.node-summary span { color: var(--text-mute); font-size: 0.7rem; font-weight: 800; text-transform: uppercase; }
.node-summary strong { color: var(--text-main); font-size: 1.45rem; }
.success-text { color: var(--success) !important; }
.warn-text { color: var(--warning) !important; }
.error-text, .nodes-error { color: var(--error) !important; }

.nodes-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.65rem;
}

.filter-field {
  display: flex;
  align-items: center;
  gap: 0.45rem;
  padding: 0.5rem 0.75rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  background: var(--bg-card);
  color: var(--text-dim);
}

.search-field {
  flex: 1 1 240px;
}

.filter-field input {
  width: 100%;
  min-width: 170px;
  border: 0;
  outline: 0;
  background: transparent;
  color: var(--text-main);
  font-size: 0.82rem;
}

.status-pills {
  display: flex;
  gap: 0.35rem;
  flex-wrap: wrap;
}

.status-pill {
  padding: 0.42rem 0.75rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--bg-card);
  color: var(--text-dim);
  font-size: 0.76rem;
  font-weight: 700;
}

.status-pill.active {
  background: var(--accent-soft);
  border-color: var(--border-active);
  color: var(--accent);
}

.clear-filter-btn {
  color: var(--accent);
  font-size: 0.76rem;
  font-weight: 700;
  padding: 0.4rem 0.55rem;
}

.label-quick-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
}

.quick-bar-label {
  color: var(--text-mute);
  font-size: 0.72rem;
  font-weight: 800;
  text-transform: uppercase;
  margin-right: 0.25rem;
}

.label-chip {
  padding: 0.2rem 0.55rem;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: var(--bg-card);
  color: var(--text-dim);
  font-family: var(--font-mono);
  font-size: 0.7rem;
}

.label-chip.small {
  font-size: 0.65rem;
  padding: 0.14rem 0.45rem;
}

.label-chip.active,
.label-chip:hover {
  border-color: var(--border-active);
  color: var(--accent);
  background: var(--accent-soft);
}

.nodes-table-wrap {
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  background: var(--bg-card);
}

.row-maintenance td {
  background: rgba(var(--warning-rgb), 0.03);
}

.node-name { display: flex; align-items: center; gap: 0.7rem; }
.node-name > div { display: flex; flex-direction: column; gap: 0.18rem; }
.node-title-row { display: flex; align-items: center; gap: 0.45rem; }
.node-name strong { color: var(--text-main); }
.node-sub { color: var(--text-mute); font-size: 0.7rem; font-family: var(--font-mono); }
.node-icon { display: grid; place-items: center; width: 34px; height: 34px; color: var(--accent); background: var(--accent-soft); border-radius: 6px; flex-shrink: 0; }
.node-icon :deep(svg) { width: 17px; height: 17px; }
.role-badge { color: var(--accent); font-size: 0.65rem; font-weight: 800; text-transform: uppercase; }

.status-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 0.3rem;
}

.node-status { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.74rem; font-weight: 700; }
.node-status.online { color: var(--success); }
.node-status.offline { color: var(--error); }
.status-dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }

.version-cell {
  display: flex;
  flex-direction: column;
  gap: 0.3rem;
}

.mono-text {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  color: var(--text-main);
}

.policy-list {
  display: flex;
  flex-wrap: wrap;
  gap: 0.22rem;
}

.policy-pill {
  padding: 0.1rem 0.34rem;
  border-radius: 4px;
  font-size: 0.6rem;
  font-weight: 700;
  text-transform: uppercase;
}

.policy-pill.allow {
  background: rgba(var(--success-rgb), 0.12);
  color: var(--success);
}

.policy-pill.deny {
  background: var(--bg-subtle);
  color: var(--text-mute);
  text-decoration: line-through;
}

.label-list {
  display: flex;
  flex-wrap: wrap;
  gap: 0.3rem;
}

.muted-text {
  color: var(--text-mute);
  font-size: 0.75rem;
}

.row-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
}

.action-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  padding: 0.32rem 0.62rem;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-dim);
  font-size: 0.72rem;
  font-weight: 700;
}

.action-btn:hover:not(:disabled) {
  border-color: var(--border-active);
  color: var(--accent);
}

.action-btn.active-maint {
  border-color: rgba(var(--warning-rgb), 0.45);
  color: var(--warning);
  background: rgba(var(--warning-rgb), 0.1);
}

.action-btn.danger:hover:not(:disabled) {
  border-color: rgba(var(--error-rgb), 0.45);
  color: var(--error);
}

.action-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.tokens-panel {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
}

.panel-header {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 1rem;
}

.panel-header h2 {
  font-size: 1.15rem;
  color: var(--text-main);
}

.panel-header p {
  font-size: 0.8rem;
  color: var(--text-dim);
}

.loading-row, .nodes-error { padding: 2rem; text-align: center; }

.fleet-modal {
  max-width: 620px;
  width: min(94vw, 620px);
}

.modal-form, .enrol-result {
  display: flex;
  flex-direction: column;
  gap: 0.9rem;
  margin-top: 1rem;
}

.field-label {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
}

.field-label span {
  font-size: 0.75rem;
  font-weight: 700;
  color: var(--text-dim);
}

.field-label input {
  padding: 0.6rem 0.75rem;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font-size: 0.85rem;
}

.checkbox-row {
  display: flex;
  align-items: center;
  gap: 0.55rem;
  font-size: 0.8rem;
  color: var(--text-dim);
}

.form-error {
  color: var(--error);
  font-size: 0.8rem;
  font-weight: 600;
}

.one-time-warning {
  display: flex;
  align-items: flex-start;
  gap: 0.65rem;
  padding: 0.75rem 0.9rem;
  border-radius: var(--radius-md);
  border: 1px solid rgba(var(--warning-rgb), 0.45);
  background: rgba(var(--warning-rgb), 0.08);
  color: var(--warning);
  font-size: 0.8rem;
}

.one-time-warning strong {
  display: block;
  color: var(--text-main);
}

.one-time-warning p {
  color: var(--text-dim);
}

.token-box {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  padding: 0.65rem 0.8rem;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--log-bg);
}

.token-box code {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  word-break: break-all;
  color: var(--text-main);
}

.snippet-tabs {
  display: flex;
  gap: 0.4rem;
}

.insecure-hint {
  font-size: 0.75rem;
  color: var(--warning);
}

.snippet-box {
  position: relative;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--log-bg);
  padding: 0.85rem;
}

.snippet-box pre {
  margin: 0;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.74rem;
  line-height: 1.45;
  color: var(--text-main);
}

.copy-snippet-btn {
  position: absolute;
  top: 0.55rem;
  right: 0.55rem;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
}

@media (max-width: 900px) {
  .nodes-hero, .panel-header { align-items: flex-start; flex-direction: column; }
  .node-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .node-summary > div:nth-child(2n) { border-right: 0; }
  .node-summary > div { border-bottom: 1px solid var(--border); }
  .nodes-table thead { display: none; }
  .nodes-table tbody tr { display: block; margin: 0.75rem; padding: 0.85rem; border: 1px solid var(--border); border-radius: var(--radius-md); }
  .nodes-table tbody td { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: 0.55rem 0; border: 0; text-align: right; }
  .nodes-table tbody td::before { content: attr(data-label); color: var(--text-mute); font-size: 0.65rem; font-weight: 800; text-transform: uppercase; }
  .node-name { text-align: left; }
  .status-stack, .row-actions, .label-list { align-items: flex-end; justify-content: flex-end; }
}
</style>
