<template>
  <div class="acc-explain">
    <div class="acc-panel">
      <h2>Who and what</h2>
      <div class="acc-form-grid">
        <div class="acc-field">
          <label for="ex-user-search">Find an account</label>
          <input
            id="ex-user-search"
            v-model="userQuery"
            class="acc-input"
            type="search"
            autocomplete="off"
            maxlength="64"
            placeholder="Start typing a user name"
            @input="searchUsersSoon"
          />
          <span v-if="usersError" class="acc-field-error" role="alert">{{ usersError }}</span>
          <ul v-if="users.length" class="acc-pick" aria-label="Accounts">
            <li v-for="u in users" :key="u.id">
              <button type="button" class="acc-pick-item" :aria-pressed="selectedUser?.id === u.id" @click="selectedUser = u">
                <span>{{ u.username }}</span>
                <span class="acc-muted">
                  {{ u.is_admin ? 'administrator' : u.team ? `team ${u.team}` : 'no team' }}<template v-if="!u.is_active"> · deactivated</template>
                </span>
              </button>
            </li>
          </ul>
          <p v-else-if="!usersLoading && !usersError" class="acc-muted">No account matches.</p>
        </div>

        <div class="acc-field">
          <label for="ex-container">Container</label>
          <input
            id="ex-container"
            v-model="containerRef"
            class="acc-input"
            list="ex-container-options"
            maxlength="255"
            autocomplete="off"
            placeholder="Container name or ID"
            @keydown.enter.prevent="explain"
          />
          <datalist id="ex-container-options">
            <option v-for="name in containerNames" :key="name" :value="name"></option>
          </datalist>
          <span v-if="containersNote" class="acc-field-help">{{ containersNote }}</span>

          <template v-if="nodeChoices.length > 1">
            <label for="ex-node" style="margin-top: 0.5rem;">Node</label>
            <select id="ex-node" v-model="nodeId" class="acc-input">
              <option v-for="n in nodeChoices" :key="n" :value="n">{{ n || 'This node' }}</option>
            </select>
          </template>
        </div>
      </div>

      <div class="acc-modal-actions" style="justify-content: space-between; align-items: center;">
        <span class="acc-muted" aria-live="polite">
          <template v-if="selectedUser">Account: <strong>{{ selectedUser.username }}</strong></template>
          <template v-else>Pick an account to explain.</template>
        </span>
        <button class="acc-btn acc-btn-primary" :disabled="!canExplain || loading" @click="explain">
          {{ loading ? 'Checking…' : 'Explain access' }}
        </button>
      </div>
    </div>

    <div v-if="error" class="acc-banner acc-error" role="alert">{{ error }}</div>

    <section v-if="result" class="acc-panel" aria-live="polite" aria-labelledby="ex-headline">
      <h2 id="ex-headline">{{ headline }}</h2>
      <p class="acc-dim" style="margin: 0 0 0.75rem;">
        <span v-if="result.user.is_admin" class="badge badge-warning">administrator</span>
        <span v-if="!result.user.is_active" class="badge badge-error">deactivated</span>
        <span v-if="result.user.team" class="badge badge-dim">team {{ result.user.team.name }}</span>
        <span v-if="result.user.is_restricted && !result.user.is_admin" class="badge badge-dim">limited by patterns</span>
        <span v-if="result.container.is_platform" class="badge badge-dim">LightHouse platform container</span>
        <span v-if="result.container.is_excluded" class="badge badge-dim">in EXCLUDE_CONTAINERS</span>
        <span v-if="result.container.is_remote" class="badge badge-dim">on node {{ result.container.node_id }}</span>
      </p>

      <ul v-if="result.warnings.length" class="acc-notes" aria-label="Things to know">
        <li v-for="(w, i) in result.warnings" :key="i">{{ w }}</li>
      </ul>

      <div class="acc-caps-head">
        <h3>What this account can do</h3>
        <div class="acc-actions">
          <button class="acc-link-btn" type="button" @click="setAll(true)">Expand all</button>
          <button class="acc-link-btn" type="button" @click="setAll(false)">Collapse all</button>
        </div>
      </div>

      <ul class="acc-caps">
        <li v-for="cap in result.capabilities" :key="cap.capability" class="acc-cap" :class="cap.allowed ? 'is-allowed' : 'is-denied'">
          <button
            type="button"
            class="acc-cap-toggle"
            :aria-expanded="!!openCaps[cap.capability]"
            :aria-controls="`ex-cap-${cap.capability}`"
            @click="openCaps[cap.capability] = !openCaps[cap.capability]"
          >
            <span class="badge" :class="cap.allowed ? 'badge-success' : 'badge-error'">{{ cap.allowed ? 'Allowed' : 'Denied' }}</span>
            <span class="acc-cap-label">{{ cap.label }}</span>
            <span class="acc-cap-summary">{{ cap.allowed ? '' : decidingMessage(cap) }}</span>
          </button>
          <ol v-if="openCaps[cap.capability]" :id="`ex-cap-${cap.capability}`" class="acc-reasons">
            <li v-for="(r, i) in cap.reasons" :key="i" :class="reasonClass(r.status)">
              <span class="acc-glyph" aria-hidden="true">{{ reasonGlyph(r.status) }}</span>
              <span class="acc-sr-only">{{ reasonLabel(r.status) }}: </span>
              <span>{{ r.message }}</span>
            </li>
          </ol>
        </li>
      </ul>

      <h3 style="margin-top: 1.1rem;">Visibility patterns that apply</h3>
      <p v-if="!result.patterns.length" class="acc-muted">No patterns are involved: administrators are not limited by patterns.</p>
      <div v-else class="acc-scroll">
        <table class="acc-table">
          <thead>
            <tr>
              <th scope="col">Pattern</th>
              <th scope="col">From</th>
              <th scope="col">Becomes</th>
              <th scope="col">Matches {{ result.container.name }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(p, i) in result.patterns" :key="i">
              <td class="acc-mono">{{ p.raw || '(none)' }}</td>
              <td>{{ patternSourceLabel(p.source, result.user.team?.name) }}</td>
              <td class="acc-mono">{{ p.valid ? p.regex : '—' }}</td>
              <td>
                <span v-if="!p.valid" class="badge badge-error" :title="p.error">ignored: {{ p.error }}</span>
                <span v-else-if="p.matches_container" class="badge badge-success">yes</span>
                <span v-else class="badge badge-dim">no</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import {
  nodesForName,
  reasonGlyph,
  reasonLabel,
  reasonClass,
  decidingReason,
  explainHeadline,
  normalizeExplanation,
  defaultOpenCapabilities,
  patternSourceLabel,
} from './helpers.js';
import './access.css';

// "Why can (or can't) this account do that to this container?" The server walks
// the same checks enforcement runs and returns one reason chain per action.
const userQuery = ref('');
const users = ref([]);
const usersLoading = ref(false);
const usersError = ref('');
const selectedUser = ref(null);
const containers = ref([]);
const containersNote = ref('');
const containerRef = ref('');
const nodeId = ref('');
const loading = ref(false);
const error = ref('');
const result = ref(null);
const openCaps = reactive({});

const containerNames = computed(() => [...new Set(containers.value.map((c) => c.name))].sort());
const nodeChoices = computed(() => nodesForName(containers.value, containerRef.value.trim()));
const canExplain = computed(() => !!selectedUser.value && containerRef.value.trim() !== '');
const headline = computed(() => explainHeadline(result.value));

// Asking about a name that exists on several nodes needs a node; otherwise the
// server picks the local one.
watch(nodeChoices, (choices) => {
  if (choices.length > 1) {
    if (!choices.includes(nodeId.value)) nodeId.value = choices[0];
  } else {
    nodeId.value = '';
  }
});

const decidingMessage = (cap) => decidingReason(cap)?.message || cap.summary;

const setAll = (value) => {
  for (const cap of result.value?.capabilities || []) openCaps[cap.capability] = value;
};

let searchTimer = null;
let searchSeq = 0;

const searchUsers = async () => {
  const seq = ++searchSeq;
  usersLoading.value = true;
  usersError.value = '';
  const q = userQuery.value.trim();
  const res = await api(`/api/admin/access/users?limit=20${q ? `&q=${encodeURIComponent(q)}` : ''}`);
  if (seq !== searchSeq) return;
  usersLoading.value = false;
  if (res.ok) users.value = res.data?.users || [];
  else usersError.value = res.error;
};

const searchUsersSoon = () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(searchUsers, 250);
};

const loadContainers = async () => {
  const res = await api('/api/admin/access/containers');
  if (!res.ok) {
    containersNote.value = 'The container list could not be loaded; type a container name or ID.';
    return;
  }
  containers.value = res.data?.containers || [];
  if (res.data?.truncated) containersNote.value = 'Only part of the container list is suggested; any name or ID still works.';
  else if (res.data?.partial) containersNote.value = `Containers on ${(res.data.unavailable_nodes || []).join(', ')} are not listed because those nodes did not answer.`;
};

const explain = async () => {
  if (!canExplain.value || loading.value) return;
  loading.value = true;
  error.value = '';
  const params = new URLSearchParams({ user_id: String(selectedUser.value.id), container: containerRef.value.trim() });
  if (nodeId.value) params.set('node_id', nodeId.value);
  const res = await api(`/api/admin/access/explain?${params}`);
  loading.value = false;
  if (!res.ok) {
    result.value = null;
    error.value = res.error;
    return;
  }
  // The server sends null for an empty list (for example no warnings).
  result.value = normalizeExplanation(res.data);
  for (const key of Object.keys(openCaps)) delete openCaps[key];
  Object.assign(openCaps, defaultOpenCapabilities(result.value.capabilities));
};

onMounted(() => {
  searchUsers();
  loadContainers();
});

onBeforeUnmount(() => clearTimeout(searchTimer));
</script>

<style scoped>
.acc-explain {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}
.acc-pick {
  list-style: none;
  margin: 0.35rem 0 0;
  padding: 0;
  max-height: 14rem;
  overflow-y: auto;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
}
.acc-pick-item {
  display: flex;
  justify-content: space-between;
  gap: 0.75rem;
  width: 100%;
  padding: 0.45rem 0.7rem;
  border: none;
  border-bottom: 1px solid var(--border-subtle);
  background: transparent;
  color: var(--text-main);
  font: inherit;
  font-size: 0.85rem;
  text-align: left;
  cursor: pointer;
}
.acc-pick-item:hover {
  background: var(--bg-subtle);
}
.acc-pick-item[aria-pressed='true'] {
  background: var(--accent-soft);
  color: var(--accent);
  font-weight: 700;
}
.acc-pick-item:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: -2px;
}
.acc-notes {
  margin: 0 0 1rem;
  padding: 0.7rem 0.9rem 0.7rem 1.9rem;
  border-radius: var(--radius-md);
  border: 1px solid rgba(var(--warning-rgb), 0.4);
  background: rgba(var(--warning-rgb), 0.08);
  font-size: 0.82rem;
  display: flex;
  flex-direction: column;
  gap: 0.3rem;
}
.acc-caps-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  margin-bottom: 0.4rem;
}
.acc-caps-head h3 {
  margin: 0;
}
.acc-caps {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 0.4rem;
}
.acc-cap {
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  overflow: hidden;
}
.acc-cap.is-denied {
  border-color: rgba(var(--error-rgb), 0.3);
}
.acc-cap-toggle {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  width: 100%;
  padding: 0.6rem 0.8rem;
  border: none;
  background: var(--bg-subtle);
  color: var(--text-main);
  font: inherit;
  font-size: 0.85rem;
  text-align: left;
  cursor: pointer;
}
.acc-cap-toggle:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: -2px;
}
.acc-cap-label {
  font-weight: 700;
  white-space: nowrap;
}
.acc-cap-summary {
  color: var(--text-dim);
  font-size: 0.8rem;
  min-width: 0;
  overflow-wrap: anywhere;
}
.acc-reasons {
  list-style: none;
  margin: 0;
  padding: 0.5rem 0.8rem 0.7rem;
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
  font-size: 0.82rem;
}
.acc-reasons li {
  display: flex;
  gap: 0.6rem;
  align-items: flex-start;
  color: var(--text-dim);
}
.acc-glyph {
  flex: none;
  width: 1.2rem;
  height: 1.2rem;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.7rem;
  font-weight: 800;
  background: var(--bg-input);
  color: var(--text-mute);
}
.reason-pass .acc-glyph {
  background: rgba(var(--success-rgb), 0.15);
  color: var(--success);
}
.reason-fail {
  color: var(--text-main);
}
.reason-fail .acc-glyph {
  background: rgba(var(--error-rgb), 0.15);
  color: var(--error);
}
.reason-skip {
  opacity: 0.8;
}
</style>
