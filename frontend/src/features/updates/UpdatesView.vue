<template>
  <div class="page-container animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Update Pipeline</h1>
        <p class="subtitle">
          Detect upstream digest changes without pulling, enforce maintenance windows and vulnerability gates, recreate safely with automatic health-based rollback, and roll back any update in one click.
        </p>
      </div>
      <div class="header-actions up-row">
        <button type="button" class="up-btn" @click="loadAll" :disabled="loading">{{ loading ? 'Refreshing…' : 'Refresh' }}</button>
        <button type="button" class="up-btn up-btn-primary" @click="runCheck" :disabled="checking">
          {{ checking ? 'Checking registries…' : 'Check Updates' }}
        </button>
      </div>
    </div>

    <div class="up-stack">
      <div class="up-kpis">
        <div class="up-kpi">
          <span class="up-kpi-val">{{ availableCount }}</span>
          <span class="up-kpi-lbl">Updates available</span>
        </div>
        <div class="up-kpi">
          <span class="up-kpi-val">{{ pendingApprovalsCount }}</span>
          <span class="up-kpi-lbl">Pending approvals</span>
        </div>
        <div class="up-kpi">
          <span class="up-kpi-val">{{ policies.length }}</span>
          <span class="up-kpi-lbl">Policies</span>
        </div>
        <div class="up-kpi">
          <span class="up-kpi-val">{{ runs.length }}</span>
          <span class="up-kpi-lbl">Recorded runs</span>
        </div>
      </div>

      <div class="tab-switcher up-tabs" role="tablist" aria-label="Update Pipeline" @keydown="onTabKeydown">
        <button
          v-for="t in visibleTabs"
          :id="`up-tab-${t.id}`"
          :key="t.id"
          type="button"
          role="tab"
          class="tab-btn"
          :class="{ active: tab === t.id }"
          :aria-selected="tab === t.id ? 'true' : 'false'"
          :tabindex="tab === t.id ? 0 : -1"
          @click="selectTab(t.id)"
        >
          {{ t.label }}
        </button>
      </div>

      <div v-if="error" class="up-callout bad" role="alert">
        {{ error }}
      </div>

      <!-- Candidates Tab -->
      <section v-if="tab === 'candidates'" class="up-card up-stack">
        <div class="up-row between">
          <div class="up-row">
            <input v-model="search" class="up-input" style="max-width: 260px;" placeholder="Filter by container or image…" aria-label="Filter candidates" />
            <select v-model="statusFilter" class="up-input" style="max-width: 180px;" aria-label="Filter status">
              <option value="all">All statuses</option>
              <option value="available">Available</option>
              <option value="pending_approval">Needs approval</option>
              <option value="blocked_gate">Blocked by gate</option>
              <option value="held">Held</option>
              <option value="cooldown">Cooldown</option>
              <option value="pinned">Pinned</option>
              <option value="up_to_date">Up to date</option>
            </select>
          </div>
          <span class="up-muted">{{ plural(filteredCandidates.length, 'candidate') }}</span>
        </div>

        <div v-if="loading && candidates.length === 0" class="up-callout info" role="status">Loading update candidates…</div>
        <div v-else-if="filteredCandidates.length === 0" class="up-callout info">
          {{ candidates.length === 0 ? 'No update candidates have been recorded yet.' : 'No update candidates match the active filter.' }}
          Click <strong>Check Updates</strong> to query upstream registries.
        </div>

        <div v-else class="up-table-wrap">
          <table class="up-table">
            <thead>
              <tr>
                <th>Workload</th>
                <th>Image &amp; Digests</th>
                <th>Jump &amp; Notes</th>
                <th>Policy</th>
                <th>Vulnerability Gate</th>
                <th>Status</th>
                <th style="text-align: right;">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="c in filteredCandidates" :key="`${c.node_id}:${c.subject}`">
                <td>
                  <div><strong>{{ c.subject }}</strong></div>
                  <div class="up-muted">
                    <span v-if="c.stack_name">Stack: {{ c.stack_name }} · </span>
                    <span>{{ c.node_id || 'local' }}</span>
                  </div>
                </td>
                <td>
                  <div><code>{{ c.image }}</code></div>
                  <div class="up-mono">
                    {{ shortDigest(c.current_digest) }} → {{ shortDigest(c.new_digest) }}
                  </div>
                </td>
                <td>
                  <div class="up-row">
                    <span v-if="badgeOf(c).visible" class="up-pill" :class="badgeOf(c).tone">{{ badgeOf(c).label }}</span>
                    <span v-else class="up-muted">—</span>
                  </div>
                  <a
                    v-if="badgeOf(c).releaseNotesUrl"
                    :href="badgeOf(c).releaseNotesUrl"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="up-link"
                  >
                    Release notes ↗
                  </a>
                </td>
                <td>
                  <span class="up-pill" :class="policyModeMeta(c.policy_mode).tone">
                    {{ policyModeMeta(c.policy_mode).label }}
                  </span>
                </td>
                <td>
                  <span class="up-pill" :class="gateOf(c).tone">{{ gateOf(c).label }}</span>
                  <div v-if="gateOf(c).diffText" class="up-muted" style="margin-top: 0.25rem;">{{ gateOf(c).diffText }}</div>
                  <div v-for="(r, idx) in gateOf(c).reasons" :key="idx" class="up-muted" style="color: var(--error);">{{ r }}</div>
                </td>
                <td>
                  <span class="up-pill" :class="candidateStatusMeta(c.status).tone">
                    {{ candidateStatusMeta(c.status).label }}
                  </span>
                  <div v-if="c.last_error" class="up-muted" style="color: var(--error); margin-top: 0.2rem;">{{ c.last_error }}</div>
                </td>
                <td style="text-align: right;">
                  <div class="up-row" style="justify-content: flex-end;">
                    <button
                      v-if="c.update_available && canApply"
                      type="button"
                      class="up-btn up-btn-primary up-btn-sm"
                      :disabled="!!busyId"
                      @click="openApplyConfirm(c)"
                    >
                      Dry run &amp; Apply
                    </button>
                    <button
                      v-if="c.update_available && c.status !== 'pending_approval'"
                      type="button"
                      class="up-btn up-btn-sm"
                      :disabled="!!busyId"
                      @click="requestApproval(c)"
                    >
                      {{ busyId === `req-${c.subject}` ? 'Requesting…' : 'Request approval' }}
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Policies Tab (Admin) -->
      <section v-else-if="tab === 'policies'" class="up-card up-stack">
        <div class="up-row between">
          <div>
            <h3 style="margin: 0;">Update Policies</h3>
            <p class="up-muted" style="margin: 0.2rem 0 0;">Precedence: container policy &gt; stack policy &gt; label policy &gt; container labels &gt; Watchtower label &gt; default (notify).</p>
          </div>
          <button v-if="isAdmin" type="button" class="up-btn up-btn-primary up-btn-sm" @click="openPolicyModal(null)">
            New Policy
          </button>
        </div>

        <div v-if="!isAdmin" class="up-callout warn">
          Only administrators can view or modify update policies.
        </div>

        <div v-else-if="policies.length === 0" class="up-callout info">
          No explicit policies configured yet. Containers use labels (<code>lighthouse.update</code>) or default to <strong>Notify</strong>.
        </div>

        <div v-else class="up-table-wrap">
          <table class="up-table">
            <thead>
              <tr>
                <th>Scope</th>
                <th>Subject</th>
                <th>Mode</th>
                <th>Window</th>
                <th>Cooldown</th>
                <th>Pin</th>
                <th>Scan Gate</th>
                <th style="text-align: right;">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in policies" :key="p.id">
                <td><span class="up-pill">{{ p.scope }}</span></td>
                <td><code>{{ p.subject }}</code></td>
                <td><span class="up-pill" :class="policyModeMeta(p.mode).tone">{{ policyModeMeta(p.mode).label }}</span></td>
                <td class="up-mono">{{ p.window || 'Anytime' }}</td>
                <td>{{ p.cooldown_hours }}h</td>
                <td>{{ pinRuleLabel(p.pin) }}</td>
                <td>{{ p.require_scan ? 'Required' : 'Optional' }}</td>
                <td style="text-align: right;">
                  <div class="up-row" style="justify-content: flex-end;">
                    <button type="button" class="up-btn up-btn-sm" @click="openPolicyModal(p)">Edit</button>
                    <button type="button" class="up-btn up-btn-danger up-btn-sm" :disabled="!!busyId" @click="deletePolicy(p)">{{ busyId === `pol-${p.id}` ? 'Deleting…' : 'Delete' }}</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Approvals Tab (Admin) -->
      <section v-else-if="tab === 'approvals'" class="up-card up-stack">
        <h3 style="margin: 0;">Approval Queue</h3>
        <div v-if="!isAdmin" class="up-callout warn">
          Only administrators can review update approvals.
        </div>
        <div v-else-if="approvals.length === 0" class="up-callout info">
          No update approvals are queued.
        </div>
        <div v-else class="up-table-wrap">
          <table class="up-table">
            <thead>
              <tr>
                <th>Workload</th>
                <th>Image &amp; Digest</th>
                <th>Requested By</th>
                <th>Gate</th>
                <th>Status</th>
                <th style="text-align: right;">Decision</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="a in approvals" :key="a.id">
                <td>
                  <strong>{{ a.subject }}</strong>
                  <div class="up-muted">{{ timeAgo(a.created_at) }}</div>
                </td>
                <td>
                  <div><code>{{ a.image }}</code></div>
                  <div class="up-mono">{{ shortDigest(a.current_digest) }} → {{ shortDigest(a.new_digest) }}</div>
                </td>
                <td>{{ a.requested_by || 'scheduler' }}</td>
                <td><span class="up-pill" :class="gateOf(a).tone">{{ gateOf(a).label }}</span></td>
                <td>
                  <span class="up-pill" :class="approvalStatusMeta(a.status).tone">{{ approvalStatusMeta(a.status).label }}</span>
                  <div v-if="a.decided_by" class="up-muted">by {{ a.decided_by }}</div>
                </td>
                <td style="text-align: right;">
                  <div v-if="a.status === 'pending'" class="up-row" style="justify-content: flex-end;">
                    <button
                      type="button"
                      class="up-btn up-btn-primary up-btn-sm"
                      :disabled="!canApproveUpdate(a, currentUser) || !!busyId"
                      :title="canApproveUpdate(a, currentUser) ? 'Approve and apply update' : 'A different administrator must approve'"
                      @click="approveItem(a)"
                    >
                      {{ busyId === `app-${a.id}` ? 'Working…' : 'Approve & Apply' }}
                    </button>
                    <button
                      type="button"
                      class="up-btn up-btn-danger up-btn-sm"
                      :disabled="!!busyId"
                      @click="denyItem(a)"
                    >
                      Deny
                    </button>
                  </div>
                  <span v-else class="up-muted">{{ a.decision_note || '—' }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Runs & Rollback Tab -->
      <section v-else class="up-card up-stack">
        <h3 style="margin: 0;">Update Runs &amp; Rollback</h3>
        <div v-if="runs.length === 0" class="up-callout info">
          No update runs have been recorded yet.
        </div>
        <div v-else class="up-table-wrap">
          <table class="up-table">
            <thead>
              <tr>
                <th>When</th>
                <th>Workload</th>
                <th>Images</th>
                <th>Trigger / Actor</th>
                <th>Status</th>
                <th>Details</th>
                <th style="text-align: right;">Rollback</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in runs" :key="r.id">
                <td>
                  <div>{{ timeAgo(r.started_at) }}</div>
                  <div class="up-muted">{{ formatDuration(r.duration_ms) }}</div>
                </td>
                <td>
                  <strong>{{ r.subject }}</strong>
                  <div class="up-muted">{{ r.kind }}</div>
                </td>
                <td>
                  <div><code>{{ r.image }}</code></div>
                  <div class="up-mono">{{ shortDigest(r.previous_image_id) }} → {{ shortDigest(r.new_image_id) }}</div>
                </td>
                <td>
                  <div>{{ r.actor_name || 'system' }}</div>
                  <div class="up-muted">{{ r.trigger }}</div>
                </td>
                <td>
                  <span class="up-pill" :class="severityClass(r.status) === 'badge-success' ? 'success' : severityClass(r.status) === 'badge-error' ? 'error' : 'warning'">
                    {{ r.status }}
                  </span>
                </td>
                <td>{{ r.message }}</td>
                <td style="text-align: right;">
                  <button
                    v-if="r.can_rollback && canApply"
                    type="button"
                    class="up-btn up-btn-danger up-btn-sm"
                    :disabled="!!busyId"
                    @click="rollbackRun(r)"
                  >
                    {{ busyId === `rb-${r.id}` ? 'Rolling back…' : 'Rollback' }}
                  </button>
                  <span v-else-if="r.rolled_back_by_run_id" class="up-muted">Rolled back (#{{ r.rolled_back_by_run_id }})</span>
                  <span v-else class="up-muted">—</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <!-- Dry-run & Apply Confirm Modal -->
    <div v-if="applyModal.open" class="up-modal-backdrop" @mousedown.self="closeApply">
      <div
        ref="applyDialog"
        class="up-modal up-stack"
        role="dialog"
        aria-modal="true"
        aria-labelledby="up-apply-title"
        tabindex="-1"
        @keydown.esc.stop="closeApply"
        @keydown="trapApplyFocus"
      >
        <div class="up-row between">
          <h3 id="up-apply-title" style="margin: 0;">Confirm Update: {{ applyModal.candidate?.subject }}</h3>
          <button type="button" class="up-btn up-btn-sm" :disabled="applyModal.applying" @click="closeApply">Close</button>
        </div>
        <div class="up-mono">
          {{ applyModal.candidate?.image }} ({{ shortDigest(applyModal.candidate?.current_digest) }} → {{ shortDigest(applyModal.candidate?.new_digest) }})
        </div>
        <div v-if="applyModal.loading" class="up-callout info" role="status">Running dry-run preflight &amp; plan…</div>
        <template v-else>
          <div v-if="applyModal.plan" class="up-callout info">{{ applyModal.plan }}</div>
          <div v-if="applyModal.error" class="up-callout bad" role="alert">{{ applyModal.error }}</div>
          <ul v-if="applyModal.findings.length" style="margin: 0; padding-left: 1.1rem;">
            <li v-for="(f, i) in applyModal.findings" :key="i" style="font-size: 0.84rem; margin-bottom: 0.25rem;">
              <span class="up-pill" :class="f.severity === 'block' ? 'error' : f.severity === 'warn' ? 'warning' : 'info'">{{ f.severity }}</span>
              {{ f.message }}
            </li>
          </ul>
          <label v-if="isAdmin" class="up-row" style="font-size: 0.82rem;">
            <input type="checkbox" v-model="applyModal.ignoreGate" :disabled="applyModal.applying" />
            <span>Override vulnerability gate blocks (admin)</span>
          </label>
        </template>
        <div class="up-row" style="justify-content: flex-end;">
          <button type="button" class="up-btn" :disabled="applyModal.applying" @click="closeApply">Cancel</button>
          <button
            v-if="applyModal.canForce && isAdmin"
            type="button"
            class="up-btn up-btn-danger"
            :disabled="applyModal.applying || applyModal.loading"
            @click="confirmApply(true)"
          >
            Override &amp; Apply
          </button>
          <button
            type="button"
            class="up-btn up-btn-primary"
            :disabled="applyModal.loading || applyModal.applying"
            @click="confirmApply(false)"
          >
            {{ applyModal.applying ? 'Updating…' : 'Confirm Update' }}
          </button>
        </div>
      </div>
    </div>

    <!-- Policy Create / Edit Modal -->
    <div v-if="policyModal.open" class="up-modal-backdrop" @mousedown.self="closePolicy">
      <div
        ref="policyDialog"
        class="up-modal up-stack"
        role="dialog"
        aria-modal="true"
        aria-labelledby="up-policy-title"
        tabindex="-1"
        @keydown.esc.stop="closePolicy"
        @keydown="trapPolicyFocus"
      >
        <div class="up-row between">
          <h3 id="up-policy-title" style="margin: 0;">{{ policyModal.id ? 'Edit Update Policy' : 'New Update Policy' }}</h3>
          <button type="button" class="up-btn up-btn-sm" :disabled="policyModal.saving" @click="closePolicy">Close</button>
        </div>
        <div class="up-grid-2">
          <div class="up-field">
            <label for="up-pol-scope">Scope</label>
            <select id="up-pol-scope" v-model="policyModal.form.scope" class="up-input">
              <option value="container">Container</option>
              <option value="stack">Stack</option>
              <option value="label">Label (key=value)</option>
            </select>
          </div>
          <div class="up-field">
            <label for="up-pol-subject">Subject</label>
            <input id="up-pol-subject" v-model="policyModal.form.subject" class="up-input" placeholder="e.g. web, myapp, or env=prod" autocomplete="off" />
          </div>
          <div class="up-field">
            <label for="up-pol-mode">Mode</label>
            <select id="up-pol-mode" v-model="policyModal.form.mode" class="up-input">
              <option value="notify">Notify</option>
              <option value="auto">Auto</option>
              <option value="approval">Approval</option>
              <option value="off">Off</option>
            </select>
          </div>
          <div class="up-field">
            <label for="up-pol-pin">Version Pin</label>
            <select id="up-pol-pin" v-model="policyModal.form.pin" class="up-input">
              <option value="none">No pin (all updates)</option>
              <option value="major-lock">Lock major (minor &amp; patch)</option>
              <option value="minor">Lock minor (patch &amp; digest)</option>
              <option value="patch">Lock patch (digest only)</option>
            </select>
          </div>
          <div class="up-field">
            <label for="up-pol-window">Window (maintenance name/ID or cron)</label>
            <input id="up-pol-window" v-model="policyModal.form.window" class="up-input" placeholder="Optional, e.g. 0 2 * * *|60|UTC" list="up-maint-windows" autocomplete="off" />
            <datalist id="up-maint-windows">
              <option v-for="w in maintenanceWindows" :key="w.id" :value="w.name">{{ w.name }}</option>
            </datalist>
          </div>
          <div class="up-field">
            <label for="up-pol-cooldown">Cooldown (hours)</label>
            <input id="up-pol-cooldown" v-model.number="policyModal.form.cooldown_hours" type="number" min="0" max="720" class="up-input" />
          </div>
          <div class="up-field">
            <label for="up-pol-health">Health Timeout (seconds)</label>
            <input id="up-pol-health" v-model.number="policyModal.form.health_timeout_seconds" type="number" min="5" max="600" class="up-input" />
          </div>
          <div class="up-field" style="justify-content: center;">
            <label style="display: flex; align-items: center; gap: 0.45rem; margin-top: 1rem;">
              <input type="checkbox" v-model="policyModal.form.require_scan" />
              <span>Require vulnerability scan gate</span>
            </label>
          </div>
        </div>
        <div v-if="policyModal.error" class="up-callout bad" role="alert">{{ policyModal.error }}</div>
        <div class="up-row" style="justify-content: flex-end;">
          <button type="button" class="up-btn" :disabled="policyModal.saving" @click="closePolicy">Cancel</button>
          <button type="button" class="up-btn up-btn-primary" :disabled="policyModal.saving" @click="savePolicy">
            {{ policyModal.saving ? 'Saving…' : 'Save Policy' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api } from '../_shared/api.js';
import { formatDuration, plural, severityClass, timeAgo } from '../_shared/format.js';
import { sharedState, showToast, userCanStart } from '../../utils/sharedState';
import { confirmDialog } from '../../components/ui/useConfirm.js';
import { useModalFocus } from '../supply/useModalFocus.js';
import {
  approvalStatusMeta,
  canApproveUpdate,
  candidateStatusMeta,
  pinRuleLabel,
  policyModeMeta,
  shortDigest,
  summarizeGate,
  updateBadgeMeta,
  validatePolicyForm,
} from './updates.js';
import './updates.css';

const route = useRoute();
const router = useRouter();

const currentUser = computed(() => sharedState.currentUser);
const isAdmin = computed(() => !!currentUser.value?.is_admin);
const canApply = computed(() => userCanStart(currentUser.value));

const loading = ref(false);
const checking = ref(false);
const error = ref('');
const busyId = ref('');
const search = ref('');
const statusFilter = ref('all');

const candidates = ref([]);
const policies = ref([]);
const approvals = ref([]);
const runs = ref([]);
const maintenanceWindows = ref([]);

const visibleTabs = computed(() => {
  const base = [
    { id: 'candidates', label: 'Candidates' },
    { id: 'runs', label: 'History & Rollback' },
  ];
  if (isAdmin.value) {
    base.splice(1, 0, { id: 'policies', label: 'Policies' }, { id: 'approvals', label: 'Approvals' });
  }
  return base;
});

const tab = computed(() => (visibleTabs.value.some((t) => t.id === route.query.tab) ? route.query.tab : 'candidates'));

function selectTab(id) {
  if (id !== tab.value) router.replace({ query: { ...route.query, tab: id } });
}

function onTabKeydown(event) {
  const idx = visibleTabs.value.findIndex((t) => t.id === tab.value);
  let next = -1;
  if (event.key === 'ArrowRight') next = (idx + 1) % visibleTabs.value.length;
  else if (event.key === 'ArrowLeft') next = (idx - 1 + visibleTabs.value.length) % visibleTabs.value.length;
  if (next >= 0) {
    event.preventDefault();
    selectTab(visibleTabs.value[next].id);
  }
}

const availableCount = computed(() => candidates.value.filter((c) => c.update_available).length);
const pendingApprovalsCount = computed(() => approvals.value.filter((a) => a.status === 'pending').length);

const filteredCandidates = computed(() => {
  const q = search.value.trim().toLowerCase();
  return candidates.value.filter((c) => {
    if (statusFilter.value !== 'all' && c.status !== statusFilter.value) return false;
    if (!q) return true;
    return `${c.subject} ${c.image} ${c.stack_name || ''}`.toLowerCase().includes(q);
  });
});

function badgeOf(c) {
  return updateBadgeMeta(c);
}

function gateOf(c) {
  return summarizeGate(c.gate_summary);
}

let loadSeq = 0;
async function loadAll() {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  const calls = [api('/api/updates/candidates'), api('/api/updates/runs')];
  if (isAdmin.value) {
    calls.push(api('/api/updates/policies'), api('/api/updates/approvals'), api('/api/maintenance-windows'));
  }
  const results = await Promise.all(calls);
  if (seq !== loadSeq) return;
  if (results[0].ok) candidates.value = results[0].data || [];
  else error.value = results[0].error;
  if (results[1].ok) runs.value = results[1].data || [];
  else if (!error.value) error.value = results[1].error;
  if (isAdmin.value) {
    if (results[2]?.ok) policies.value = results[2].data || [];
    else if (!error.value) error.value = results[2]?.error || '';
    if (results[3]?.ok) approvals.value = results[3].data || [];
    else if (!error.value) error.value = results[3]?.error || '';
    if (results[4]?.ok) maintenanceWindows.value = results[4].data || [];
  }
  loading.value = false;
}

async function runCheck() {
  if (checking.value) return;
  checking.value = true;
  const res = await api('/api/updates/check', { method: 'POST', body: { remote: true } });
  checking.value = false;
  if (!res.ok) {
    showToast('Check failed', res.error, 'error');
    return;
  }
  const count = res.data?.updates_available ?? 0;
  showToast('Update check complete', count > 0 ? `${count} update(s) available.` : 'All checked containers are up to date.', count > 0 ? 'warning' : 'success');
  await loadAll();
}

const applyModal = reactive({
  open: false,
  loading: false,
  applying: false,
  candidate: null,
  plan: '',
  findings: [],
  error: '',
  canForce: false,
  ignoreGate: false,
});
const applyDialog = ref(null);
const policyDialog = ref(null);
const { trapFocus: trapApplyFocus } = useModalFocus(computed(() => applyModal.open), applyDialog);

let applySeq = 0;

function closeApply() {
  if (applyModal.applying) return;
  applySeq++;
  applyModal.open = false;
}

function closePolicy() {
  if (policyModal.saving) return;
  policyModal.open = false;
}

async function openApplyConfirm(c) {
  const seq = ++applySeq;
  applyModal.open = true;
  applyModal.loading = true;
  applyModal.applying = false;
  applyModal.candidate = c;
  applyModal.plan = '';
  applyModal.findings = [];
  applyModal.error = '';
  applyModal.canForce = false;
  applyModal.ignoreGate = false;

  const res = await api('/api/updates/apply', {
    method: 'POST',
    body: { subject: c.subject, digest: c.new_digest || '', dry_run: true },
  });
  if (seq !== applySeq) return;
  applyModal.loading = false;
  const report = res.data;
  if (report?.plan || report?.findings) {
    applyModal.plan = report.plan || '';
    applyModal.findings = report.findings || [];
    applyModal.canForce = report.run?.status === 'blocked' && applyModal.findings.some((f) => f.severity === 'block' && f.overridable);
    if (report.run?.status === 'blocked') {
      applyModal.error = report.run.message || 'Blocked by preflight check';
    }
  } else if (!res.ok) {
    applyModal.error = res.error;
  }
}

async function confirmApply(force) {
  if (!applyModal.candidate || applyModal.applying || applyModal.loading) return;
  applyModal.applying = true;
  applyModal.error = '';
  const res = await api('/api/updates/apply', {
    method: 'POST',
    body: {
      subject: applyModal.candidate.subject,
      digest: applyModal.candidate.new_digest || '',
      dry_run: false,
      force,
      ignore_gate: applyModal.ignoreGate,
    },
  });
  applyModal.applying = false;
  if (res.ok) {
    const status = res.data?.status;
    showToast(
      status === 'rolled_back' ? 'Update rolled back' : 'Update applied',
      res.data?.message || 'Completed.',
      status === 'rolled_back' ? 'warning' : 'success',
    );
    applyModal.open = false;
    await loadAll();
  } else {
    applyModal.error = res.error;
    if (res.status === 409 && Array.isArray(res.data?.findings)) {
      applyModal.findings = res.data.findings;
      applyModal.canForce = res.data.findings.some((f) => f.severity === 'block' && f.overridable);
    }
  }
}

async function requestApproval(c) {
  if (busyId.value) return;
  busyId.value = `req-${c.subject}`;
  const res = await api('/api/updates/approvals', {
    method: 'POST',
    body: { subject: c.subject },
  });
  busyId.value = '';
  if (res.ok) {
    showToast('Approval requested', `${c.subject} queued for a second administrator.`, 'success');
    await loadAll();
  } else {
    showToast('Error', res.error, 'error');
  }
}

async function approveItem(a) {
  if (busyId.value) return;
  const ok = await confirmDialog({
    title: 'Approve and apply update?',
    message: `This pulls the new image and recreates ${a.subject} now, with automatic rollback if it does not become healthy.`,
    confirmText: 'Approve & Apply',
    variant: 'warning',
  });
  if (!ok || busyId.value) return;
  busyId.value = `app-${a.id}`;
  const res = await api(`/api/updates/approvals/${encodeURIComponent(a.id)}/approve`, { method: 'POST', body: {} });
  busyId.value = '';
  if (res.ok) {
    showToast('Approved', `Update applied for ${a.subject}.`, 'success');
    await loadAll();
  } else {
    showToast('Approval failed', res.error, 'error');
  }
}

async function denyItem(a) {
  if (busyId.value) return;
  const ok = await confirmDialog({
    title: 'Deny update?',
    message: `Deny the queued update for ${a.subject}? It will be dismissed until a newer image appears.`,
    confirmText: 'Deny',
    variant: 'danger',
  });
  if (!ok || busyId.value) return;
  busyId.value = `app-${a.id}`;
  const res = await api(`/api/updates/approvals/${encodeURIComponent(a.id)}/deny`, { method: 'POST', body: { note: 'Denied via Updates UI' } });
  busyId.value = '';
  if (res.ok) {
    showToast('Denied', `Update for ${a.subject} denied.`, 'info');
    await loadAll();
  } else {
    showToast('Error', res.error, 'error');
  }
}

async function rollbackRun(r) {
  if (busyId.value) return;
  const ok = await confirmDialog({
    title: 'Roll back this update?',
    message: `Roll back ${r.subject} to its previous image ${shortDigest(r.previous_image_id)}? The container is recreated.`,
    confirmText: 'Roll back',
    variant: 'danger',
  });
  if (!ok || busyId.value) return;
  busyId.value = `rb-${r.id}`;
  const res = await api('/api/updates/rollback', { method: 'POST', body: { run_id: r.id } });
  busyId.value = '';
  if (res.ok) {
    showToast('Rolled back', res.data?.message || `${r.subject} restored.`, 'success');
    await loadAll();
  } else {
    showToast('Rollback failed', res.error, 'error');
  }
}

const policyModal = reactive({
  open: false,
  saving: false,
  id: null,
  error: '',
  form: {
    scope: 'container',
    subject: '',
    mode: 'notify',
    window: '',
    cooldown_hours: 24,
    pin: 'none',
    require_scan: false,
    health_timeout_seconds: 60,
  },
});

function openPolicyModal(p) {
  policyModal.open = true;
  policyModal.error = '';
  policyModal.id = p ? p.id : null;
  policyModal.form = p
    ? {
        scope: p.scope,
        subject: p.subject,
        mode: p.mode,
        window: p.window || '',
        cooldown_hours: p.cooldown_hours ?? 24,
        pin: p.pin || 'none',
        require_scan: !!p.require_scan,
        health_timeout_seconds: p.health_timeout_seconds ?? 60,
      }
    : {
        scope: 'container',
        subject: '',
        mode: 'notify',
        window: '',
        cooldown_hours: 24,
        pin: 'none',
        require_scan: false,
        health_timeout_seconds: 60,
      };
}

async function savePolicy() {
  if (policyModal.saving) return;
  policyModal.error = validatePolicyForm(policyModal.form);
  if (policyModal.error) return;
  policyModal.saving = true;
  const path = policyModal.id ? `/api/updates/policies/${encodeURIComponent(policyModal.id)}` : '/api/updates/policies';
  const method = policyModal.id ? 'PUT' : 'POST';
  const res = await api(path, { method, body: { ...policyModal.form, subject: policyModal.form.subject.trim() } });
  policyModal.saving = false;
  if (res.ok) {
    policyModal.open = false;
    showToast('Saved', 'Update policy saved.', 'success');
    await loadAll();
  } else {
    policyModal.error = res.error;
  }
}

const { trapFocus: trapPolicyFocus } = useModalFocus(computed(() => policyModal.open), policyDialog);

async function deletePolicy(p) {
  if (busyId.value) return;
  const ok = await confirmDialog({
    title: 'Delete update policy?',
    message: `Delete the policy for ${p.scope}:${p.subject}? Matching containers fall back to labels or the default (notify).`,
    confirmText: 'Delete',
    variant: 'danger',
  });
  if (!ok || busyId.value) return;
  busyId.value = `pol-${p.id}`;
  const res = await api(`/api/updates/policies/${encodeURIComponent(p.id)}`, { method: 'DELETE' });
  busyId.value = '';
  if (res.ok) {
    showToast('Deleted', 'Policy removed.', 'info');
    await loadAll();
  } else {
    showToast('Error', res.error, 'error');
  }
}

onMounted(loadAll);
onUnmounted(() => {
  loadSeq++;
  applySeq++;
});
</script>
