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

    <div class="pol-tabs" role="tablist" aria-label="Approval views">
      <button
        v-for="t in tabs"
        :key="t.id"
        type="button"
        class="pol-tab"
        role="tab"
        :aria-selected="tab === t.id"
        @click="tab = t.id"
      >
        {{ t.label }}
      </button>
    </div>

    <p v-if="error" class="pol-state pol-state-error" role="alert">{{ error }}</p>

    <!-- Approvals Table (Pending / Mine / History) -->
    <section v-if="tab !== 'break-glass'" class="pol-panel">
      <div class="pol-head">
        <h2>{{ tabs.find((t) => t.id === tab)?.label }}</h2>
      </div>
      <p v-if="!filteredApprovals.length" class="pol-state">No approval requests in this view.</p>
      <table v-else class="pol-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Resource / Action</th>
            <th>Requester</th>
            <th>Reason</th>
            <th>Status</th>
            <th>When</th>
            <th>Actions</th>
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
            <td>{{ timeAgo(a.created_at) }}</td>
            <td>
              <div v-if="canApproveRequest(currentUser, a, teamApprovers)" class="pol-row">
                <button type="button" class="pol-btn pol-btn-primary" @click="decideApproval(a.id, true)">Approve</button>
                <button type="button" class="pol-btn pol-btn-danger" @click="decideApproval(a.id, false)">Deny</button>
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

      <div class="pol-card" style="margin-bottom: 1rem;">
        <h3>Request Temporary Elevation</h3>
        <div class="pol-grid">
          <div>
            <label for="bg-scope">Scope (<code>all-policy</code> or comma-separated rule IDs)</label>
            <input id="bg-scope" v-model="bgForm.scope" class="pol-input" placeholder="all-policy" />
          </div>
          <div>
            <label for="bg-duration">Duration (minutes, max 480)</label>
            <input id="bg-duration" v-model.number="bgForm.duration_minutes" type="number" min="1" max="480" class="pol-input" />
          </div>
          <div>
            <label for="bg-reason">Incident / Justification *</label>
            <input id="bg-reason" v-model="bgForm.reason" class="pol-input" placeholder="Incident #42 network troubleshooting" />
          </div>
        </div>
        <p v-if="bgError" class="pol-state pol-state-error">{{ bgError }}</p>
        <div class="pol-row" style="margin-top: 0.4rem;">
          <button type="button" class="pol-btn pol-btn-primary" :disabled="bgSubmitting" @click="submitBreakGlass">
            {{ bgSubmitting ? 'Submitting…' : 'Request Elevation' }}
          </button>
        </div>
      </div>

      <p v-if="!grants.length" class="pol-state">No break-glass requests or grants.</p>
      <table v-else class="pol-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>User</th>
            <th>Scope</th>
            <th>Reason</th>
            <th>Duration</th>
            <th>Status</th>
            <th>Actions</th>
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
                expires {{ new Date(g.expires_at).toLocaleTimeString() }}
              </div>
            </td>
            <td>
              <div class="pol-row">
                <button v-if="canGrantBreakGlass(currentUser, g)" type="button" class="pol-btn pol-btn-primary" @click="grantBreakGlass(g.id)">Grant</button>
                <button v-if="currentUser?.is_admin && g.status === 'pending'" type="button" class="pol-btn pol-btn-danger" @click="denyBreakGlass(g.id)">Deny</button>
                <button v-if="canRevokeBreakGlass(currentUser, g)" type="button" class="pol-btn pol-btn-danger" @click="revokeBreakGlass(g.id)">Revoke</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </section>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue';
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
const loading = ref(false);
const error = ref('');
const approvals = ref([]);
const grants = ref([]);
const teamApprovers = ref(false);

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

const loadAll = async () => {
  loading.value = true;
  error.value = '';
  const [appRes, bgRes, cfgRes] = await Promise.all([
    api('/api/approvals'),
    api('/api/break-glass'),
    api('/api/policy/config'),
  ]);
  if (!appRes.ok) error.value = appRes.error;
  else approvals.value = appRes.data || [];
  if (bgRes.ok) grants.value = bgRes.data || [];
  if (cfgRes.ok) teamApprovers.value = !!cfgRes.data.team_approvers;
  loading.value = false;
};

const decideApproval = async (id, approve) => {
  const action = approve ? 'approve' : 'deny';
  const res = await api(`/api/approvals/${id}/${action}`, { method: 'POST', body: {} });
  if (!res.ok) {
    showToast('Action Failed', res.error, 'error');
    return;
  }
  showToast(approve ? 'Approved' : 'Denied', `Approval #${id} ${res.data.status}`, 'success');
  await loadAll();
};

const submitBreakGlass = async () => {
  bgError.value = '';
  const msg = validateBreakGlassRequest(bgForm);
  if (msg) {
    bgError.value = msg;
    return;
  }
  bgSubmitting.value = true;
  const res = await api('/api/break-glass/request', { method: 'POST', body: bgForm });
  bgSubmitting.value = false;
  if (!res.ok) {
    bgError.value = res.error;
    return;
  }
  bgForm.reason = '';
  showToast('Requested', `Break-glass request #${res.data.id} submitted`, 'success');
  await loadAll();
};

const grantBreakGlass = async (id) => {
  const res = await api(`/api/break-glass/${id}/grant`, { method: 'POST', body: {} });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else {
    showToast('Granted', `Break-glass #${id} active`, 'success');
    await loadAll();
  }
};

const denyBreakGlass = async (id) => {
  const res = await api(`/api/break-glass/${id}/deny`, { method: 'POST', body: {} });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else await loadAll();
};

const revokeBreakGlass = async (id) => {
  const res = await api(`/api/break-glass/${id}/revoke`, { method: 'POST', body: {} });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else {
    showToast('Revoked', `Break-glass #${id} revoked`, 'success');
    await loadAll();
  }
};

onMounted(loadAll);
</script>
