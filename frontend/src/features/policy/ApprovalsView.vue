<template>
  <div class="pol-page animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Approvals & Break-Glass</h1>
        <p class="subtitle">
          Review peer approvals for policy-gated workloads and manage time-boxed break-glass elevation requests (maximum 8 hours, audited).
        </p>
      </div>
      <div class="pol-row">
        <button type="button" class="pol-btn" :disabled="loading" @click="loadAll">
          {{ loading ? 'Loading…' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="pol-tabs" role="tablist" aria-label="Approval views" @keydown="onTabKey">
      <button
        v-for="t in tabs"
        :id="`appr-tab-${t.id}`"
        :key="t.id"
        type="button"
        class="pol-tab"
        role="tab"
        :aria-selected="tab === t.id"
        aria-controls="appr-panel"
        :tabindex="tab === t.id ? 0 : -1"
        @click="selectTab(t.id)"
      >
        {{ t.label }}
      </button>
    </div>

    <p v-if="error" class="pol-state pol-state-error" role="alert">{{ error }}</p>

    <div id="appr-panel" role="tabpanel" :aria-labelledby="`appr-tab-${tab}`">
    <!-- Approvals Table (Pending / Mine / History) -->
    <section v-if="tab !== 'break-glass'" class="pol-panel">
      <div class="pol-head">
        <h2>{{ tabs.find((t) => t.id === tab)?.label }}</h2>
      </div>
      <p v-if="loading && !loaded" class="pol-state" role="status">Loading approvals…</p>
      <p v-else-if="!filteredApprovals.length" class="pol-state">No approval requests in this view.</p>
      <table v-else class="pol-table">
        <thead>
          <tr>
            <th scope="col">ID</th>
            <th scope="col">Resource / Action</th>
            <th scope="col">Requester</th>
            <th scope="col">Reason</th>
            <th scope="col">Status</th>
            <th scope="col">When</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="a in filteredApprovals" :key="a.id">
            <td>#{{ a.id }}</td>
            <td>
              <strong>{{ a.resource }}</strong><br />
              <code>{{ a.op_id || a.kind }}</code>
            </td>
            <td>{{ a.requester_name }}</td>
            <td>{{ a.reason }}</td>
            <td>
              <span class="badge" :class="policyEffectClass(a.status)">{{ a.status }}</span>
              <div v-if="a.decided_by_name" class="pol-muted" style="margin: 0.2rem 0 0;">
                by {{ a.decided_by_name }}
              </div>
            </td>
            <td :title="stamp(a.created_at)">{{ timeAgo(a.created_at) }}</td>
            <td>
              <div v-if="canApproveRequest(currentUser, a, teamApprovers)" class="pol-row">
                <template v-if="confirmKey === `approval:${a.id}:approve` || confirmKey === `approval:${a.id}:deny`">
                  <button
                    type="button"
                    class="pol-btn"
                    :class="confirmKey.endsWith(':approve') ? 'pol-btn-primary' : 'pol-btn-danger'"
                    :disabled="!!busyKey"
                    @click="decideApproval(a.id, confirmKey.endsWith(':approve'))"
                  >
                    {{ busyKey === confirmKey ? 'Working…' : confirmKey.endsWith(':approve') ? 'Confirm approve' : 'Confirm deny' }}
                  </button>
                  <button type="button" class="pol-btn" :disabled="!!busyKey" @click="confirmKey = ''">Cancel</button>
                </template>
                <template v-else>
                  <button type="button" class="pol-btn pol-btn-primary" :disabled="!!busyKey" @click="confirmKey = `approval:${a.id}:approve`">Approve</button>
                  <button type="button" class="pol-btn pol-btn-danger" :disabled="!!busyKey" @click="confirmKey = `approval:${a.id}:deny`">Deny</button>
                </template>
              </div>
              <span v-else-if="a.status === 'pending' && a.requester_user_id === currentUser?.id" class="pol-muted">
                Awaiting peer approval
              </span>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <!-- Break-Glass Elevation -->
    <section v-else class="pol-panel">
      <div class="pol-head">
        <h2>Break-Glass Elevation (JIT)</h2>
      </div>

      <form class="pol-card" style="margin-bottom: 1rem;" @submit.prevent="submitBreakGlass">
        <h3>Request Temporary Elevation</h3>
        <div class="pol-grid">
          <div>
            <label for="bg-scope">Scope (<code>all-policy</code> or comma-separated rule IDs)</label>
            <input id="bg-scope" v-model="bgForm.scope" class="pol-input" placeholder="all-policy" />
          </div>
          <div>
            <label for="bg-duration">Duration (minutes, max 480)</label>
            <input id="bg-duration" v-model.number="bgForm.duration_minutes" type="number" min="1" max="480" step="1" class="pol-input" />
          </div>
          <div>
            <label for="bg-reason">Incident / Justification *</label>
            <input id="bg-reason" v-model="bgForm.reason" class="pol-input" maxlength="500" placeholder="Incident #42 network troubleshooting" />
          </div>
        </div>
        <p v-if="bgError" class="pol-state pol-state-error" role="alert">{{ bgError }}</p>
        <div class="pol-row" style="margin-top: 0.4rem;">
          <button type="submit" class="pol-btn pol-btn-primary" :disabled="bgSubmitting">
            {{ bgSubmitting ? 'Submitting…' : 'Request Elevation' }}
          </button>
        </div>
      </form>

      <p v-if="loading && !loaded" class="pol-state" role="status">Loading break-glass requests…</p>
      <p v-else-if="!grants.length" class="pol-state">No break-glass requests or grants.</p>
      <table v-else class="pol-table">
        <thead>
          <tr>
            <th scope="col">ID</th>
            <th scope="col">User</th>
            <th scope="col">Scope</th>
            <th scope="col">Reason</th>
            <th scope="col">Duration</th>
            <th scope="col">Status</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="g in grants" :key="g.id">
            <td>#{{ g.id }}</td>
            <td>{{ g.username }}</td>
            <td><code>{{ g.scope }}</code></td>
            <td>{{ g.reason }}</td>
            <td>{{ g.duration_minutes }} min</td>
            <td>
              <span class="badge" :class="policyEffectClass(g.status)">{{ g.status }}</span>
              <div v-if="g.expires_at && g.status === 'active'" class="pol-muted" style="margin: 0.2rem 0 0;">
                expires {{ clock(g.expires_at) }}
              </div>
            </td>
            <td>
              <div class="pol-row">
                <template v-if="confirmKey.startsWith(`grant:${g.id}:`)">
                  <button
                    type="button"
                    class="pol-btn"
                    :class="confirmKey.endsWith(':grant') ? 'pol-btn-primary' : 'pol-btn-danger'"
                    :disabled="!!busyKey"
                    @click="runGrantAction(g.id, confirmKey.split(':')[2])"
                  >
                    {{ busyKey === confirmKey ? 'Working…' : `Confirm ${confirmKey.split(':')[2]}` }}
                  </button>
                  <button type="button" class="pol-btn" :disabled="!!busyKey" @click="confirmKey = ''">Cancel</button>
                </template>
                <template v-else>
                  <button v-if="canGrantBreakGlass(currentUser, g)" type="button" class="pol-btn pol-btn-primary" :disabled="!!busyKey" @click="confirmKey = `grant:${g.id}:grant`">Grant</button>
                  <button v-if="currentUser?.is_admin && g.status === 'pending'" type="button" class="pol-btn pol-btn-danger" :disabled="!!busyKey" @click="confirmKey = `grant:${g.id}:deny`">Deny</button>
                  <button v-if="canRevokeBreakGlass(currentUser, g)" type="button" class="pol-btn pol-btn-danger" :disabled="!!busyKey" @click="confirmKey = `grant:${g.id}:revoke`">Revoke</button>
                </template>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </section>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { sharedState, showToast } from '../../utils/sharedState';
import {
  canApproveRequest,
  canGrantBreakGlass,
  canRevokeBreakGlass,
  policyEffectClass,
  validateBreakGlassRequest,
} from './helpers.js';
import './policy.css';

const tabs = [
  { id: 'pending', label: 'Pending Approvals' },
  { id: 'mine', label: 'My Requests' },
  { id: 'history', label: 'History' },
  { id: 'break-glass', label: 'Break-Glass' },
];

const tab = ref('pending');
const loading = ref(true);
const loaded = ref(false);
const error = ref('');
const approvals = ref([]);
const grants = ref([]);
const teamApprovers = ref(false);
// Which action is waiting for a second click, and which one is running.
const confirmKey = ref('');
const busyKey = ref('');
let loadSeq = 0;

const bgSubmitting = ref(false);
const bgError = ref('');
const bgForm = reactive({
  scope: 'all-policy',
  duration_minutes: 60,
  reason: '',
});

const currentUser = computed(() => sharedState.currentUser);

const filteredApprovals = computed(() => {
  const uid = currentUser.value?.id;
  if (tab.value === 'pending') return approvals.value.filter((a) => a.status === 'pending');
  if (tab.value === 'mine') return approvals.value.filter((a) => a.requester_user_id === uid);
  return approvals.value.filter((a) => a.status !== 'pending');
});

const stamp = (ts) => {
  const date = new Date(ts);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
};

const clock = (ts) => {
  const date = new Date(ts);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleTimeString();
};

const selectTab = (id) => {
  tab.value = id;
  confirmKey.value = '';
};

const onTabKey = (event) => {
  const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
  if (!step) return;
  event.preventDefault();
  const index = tabs.findIndex((t) => t.id === tab.value);
  const next = tabs[(index + step + tabs.length) % tabs.length];
  selectTab(next.id);
  document.getElementById(`appr-tab-${next.id}`)?.focus();
};

const loadAll = async () => {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  const [appRes, bgRes, cfgRes] = await Promise.all([
    api('/api/approvals'),
    api('/api/break-glass'),
    api('/api/policy/config'),
  ]);
  if (seq !== loadSeq) return;
  const failure = [appRes, bgRes].find((r) => !r.ok);
  if (failure) error.value = failure.error;
  if (appRes.ok) approvals.value = appRes.data || [];
  if (bgRes.ok) grants.value = bgRes.data || [];
  if (cfgRes.ok) teamApprovers.value = !!cfgRes.data?.team_approvers;
  loaded.value = true;
  loading.value = false;
};

const decideApproval = async (id, approve) => {
  if (busyKey.value) return;
  busyKey.value = confirmKey.value;
  const res = await api(`/api/approvals/${encodeURIComponent(id)}/${approve ? 'approve' : 'deny'}`, { method: 'POST', body: {} });
  busyKey.value = '';
  confirmKey.value = '';
  if (!res.ok) {
    showToast('Action Failed', res.error, 'error');
    await loadAll();
    return;
  }
  showToast(approve ? 'Approved' : 'Denied', `Approval #${id} ${res.data?.status || ''}`.trim(), 'success');
  await loadAll();
};

const submitBreakGlass = async () => {
  if (bgSubmitting.value) return;
  bgError.value = '';
  const msg = validateBreakGlassRequest(bgForm);
  if (msg) {
    bgError.value = msg;
    return;
  }
  bgSubmitting.value = true;
  const res = await api('/api/break-glass/request', {
    method: 'POST',
    body: { scope: bgForm.scope.trim(), reason: bgForm.reason.trim(), duration_minutes: Number(bgForm.duration_minutes) },
  });
  bgSubmitting.value = false;
  if (!res.ok) {
    bgError.value = res.error;
    return;
  }
  bgForm.reason = '';
  showToast('Requested', `Break-glass request #${res.data?.id} submitted`, 'success');
  await loadAll();
};

const GRANT_MESSAGES = {
  grant: ['Granted', 'active'],
  deny: ['Denied', 'denied'],
  revoke: ['Revoked', 'revoked'],
};

// runGrantAction performs a confirmed grant, deny or revoke of one break-glass request.
const runGrantAction = async (id, action) => {
  if (busyKey.value || !GRANT_MESSAGES[action]) return;
  busyKey.value = confirmKey.value;
  const res = await api(`/api/break-glass/${encodeURIComponent(id)}/${action}`, { method: 'POST', body: {} });
  busyKey.value = '';
  confirmKey.value = '';
  if (!res.ok) {
    showToast('Failed', res.error, 'error');
    await loadAll();
    return;
  }
  const [title, state] = GRANT_MESSAGES[action];
  showToast(title, `Break-glass #${id} ${state}`, 'success');
  await loadAll();
};

onMounted(loadAll);
onBeforeUnmount(() => {
  loadSeq += 1;
});
</script>
