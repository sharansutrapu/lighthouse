<template>
  <section v-if="state !== 'hidden'" class="acc-panel acc-ownership" aria-labelledby="ownership-title">
    <div class="acc-own-head">
      <h2 id="ownership-title">Ownership</h2>
      <button v-if="isAdmin && state === 'ready'" type="button" class="acc-btn acc-btn-sm" @click="editing = true">Edit</button>
    </div>

    <p v-if="state === 'loading'" class="acc-muted" role="status">Loading…</p>
    <p v-else-if="state === 'error'" class="acc-muted" role="alert">Ownership could not be loaded.</p>

    <template v-else>
      <p v-if="empty" class="acc-muted">
        No project, environment or owner is set for this container.
        <template v-if="isAdmin">Use Edit to assign them.</template>
      </p>

      <template v-else>
        <dl class="acc-own-grid">
          <div>
            <dt>Project</dt>
            <dd>
              <router-link v-if="projectLink" :to="{ path: '/projects', query: { project: projectLink.id } }">{{ ownership.project }}</router-link>
              <template v-else>{{ ownership.project || 'Not set' }}</template>
            </dd>
          </div>
          <div>
            <dt>Environment</dt>
            <dd>
              <span v-if="ownership.environment" class="acc-chip" :class="environmentClass(ownership.environment)">{{ environmentLabel(ownership.environment) }}</span>
              <template v-else>Not set</template>
            </dd>
          </div>
          <div>
            <dt>Owner team</dt>
            <dd>{{ ownership.owner_team || 'Not set' }}</dd>
          </div>
          <div>
            <dt>Runbook</dt>
            <dd>
              <a v-if="runbookUrl" :href="runbookUrl" class="acc-ext-link" target="_blank" rel="noopener noreferrer">Open runbook ↗</a>
              <template v-else>None</template>
            </dd>
          </div>
        </dl>
        <p class="acc-muted" style="margin: 0.6rem 0 0;">
          {{ sourceLabel(ownership.source) }}
          <template v-if="repoUrl"> · <a :href="repoUrl" class="acc-ext-link" target="_blank" rel="noopener noreferrer">Repository ↗</a></template>
          <template v-if="dashboardUrl"> · <a :href="dashboardUrl" class="acc-ext-link" target="_blank" rel="noopener noreferrer">Dashboard ↗</a></template>
        </p>
      </template>
    </template>

    <AssignmentDialog v-if="editing" :name="container.name" :node-id="nodeId" @close="editing = false" @saved="onSaved" />
  </section>
</template>

<script setup>
// The "Ownership" card on a container's page: which project it belongs to, in
// which environment, owned by which team, and where its runbook is. It sits in
// the container-detail slot, and stays out of the way when the server has
// nothing to say (for example for a container the account cannot see).
import { ref, computed, watch, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { sharedState } from '../../utils/sharedState';
import AssignmentDialog from './AssignmentDialog.vue';
import { environmentLabel, environmentClass, sourceLabel, safeHttpUrl, ownershipIsEmpty, assignmentNodeId } from './helpers.js';
import './access.css';

const props = defineProps({ container: { type: Object, default: null } });

const state = ref('loading');
const ownership = ref(null);
const projectLink = ref(null);
const editing = ref(false);
let requestSeq = 0;

const isAdmin = computed(() => !!sharedState.currentUser?.is_admin);
const nodeId = computed(() => assignmentNodeId(props.container?.node_id, sharedState.deploymentMode === 'hub'));
const empty = computed(() => ownershipIsEmpty(ownership.value));
const runbookUrl = computed(() => safeHttpUrl(projectLink.value?.runbook_url));
const repoUrl = computed(() => safeHttpUrl(projectLink.value?.repo_url));
const dashboardUrl = computed(() => safeHttpUrl(projectLink.value?.dashboard_url));

const load = async () => {
  // Bumped first, so an answer for the previous container can no longer apply.
  const seq = ++requestSeq;
  const name = props.container?.name;
  if (!name) {
    state.value = 'hidden';
    return;
  }
  state.value = 'loading';
  const query = new URLSearchParams({ kind: 'container', name });
  if (nodeId.value) query.set('node_id', nodeId.value);
  const res = await api(`/api/resources/ownership?${query}`);
  if (seq !== requestSeq) return;
  if (res.ok && res.data?.ownership) {
    ownership.value = res.data.ownership;
    projectLink.value = res.data.project || null;
    state.value = 'ready';
  } else if (res.status === 404 || res.status === 400) {
    // Not visible to this account (or not a nameable resource): say nothing.
    state.value = 'hidden';
  } else {
    state.value = 'error';
  }
};

const onSaved = () => {
  editing.value = false;
  return load();
};

watch(() => [props.container?.name, props.container?.node_id], load);
onMounted(load);
</script>

<style scoped>
.acc-ownership {
  margin-top: 1.5rem;
}
.acc-own-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  margin-bottom: 0.75rem;
}
.acc-own-head h2 {
  margin: 0;
}
.acc-own-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 0.85rem 1.5rem;
  margin: 0;
}
.acc-own-grid dt {
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--text-mute);
}
.acc-own-grid dd {
  margin: 0.2rem 0 0;
  font-size: 0.88rem;
  color: var(--text-main);
}
</style>
