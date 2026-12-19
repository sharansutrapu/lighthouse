<template>
  <AccessModal :title="`Ownership of ${name}`" :busy="busy" @close="emit('close')">
    <div v-if="loading" class="acc-state" role="status">
      <div class="acc-spinner"></div>
      Loading…
    </div>

    <div v-else-if="loadFailed">
      <div class="acc-banner acc-error" role="alert">{{ error }}</div>
      <div class="acc-modal-actions">
        <button type="button" class="acc-btn" @click="emit('close')">Close</button>
      </div>
    </div>

    <form v-else novalidate @submit.prevent="save">
      <p class="acc-dim" style="margin: 0 0 0.75rem;">
        What you set here wins over the Compose and <code>lighthouse.*</code> labels. Leave a field empty to use what the labels say.
      </p>
      <p v-if="current" class="acc-muted" style="margin: 0 0 0.85rem;">
        Right now: project <strong>{{ current.project || 'none' }}</strong>, environment
        <strong>{{ environmentLabel(current.environment) }}</strong>, owner team <strong>{{ current.owner_team || 'none' }}</strong>
        ({{ sourceLabel(current.source) }}).
      </p>
      <div v-if="error" class="acc-banner acc-error" role="alert" style="margin-bottom: 0.85rem;">{{ error }}</div>

      <div class="acc-form-grid">
        <div class="acc-field">
          <label for="ad-project">Project</label>
          <select id="ad-project" v-model="form.projectId" class="acc-input">
            <option value="">Use the labels</option>
            <option v-for="p in projects" :key="p.id" :value="p.id">{{ p.name }}</option>
          </select>
        </div>

        <div class="acc-field">
          <label for="ad-env">Environment</label>
          <input
            id="ad-env"
            v-model="form.environment"
            class="acc-input"
            list="ad-env-options"
            maxlength="32"
            autocomplete="off"
            placeholder="prod, staging, dev…"
            :aria-invalid="envProblem ? 'true' : 'false'"
            :aria-describedby="envProblem ? 'ad-env-error' : undefined"
          />
          <datalist id="ad-env-options">
            <option value="prod"></option>
            <option value="staging"></option>
            <option value="dev"></option>
          </datalist>
          <span v-if="envProblem" id="ad-env-error" class="acc-field-error">{{ envProblem }}</span>
        </div>

        <div class="acc-field acc-span">
          <label for="ad-team">Owner team</label>
          <select id="ad-team" v-model="form.ownerTeamId" class="acc-input">
            <option value="">Use the project's owner or the labels</option>
            <option v-for="t in teams" :key="t.id" :value="t.id">{{ t.name }}</option>
          </select>
        </div>
      </div>

      <div class="acc-modal-actions">
        <button v-if="hadOverride" type="button" class="acc-btn acc-btn-danger" :disabled="busy" @click="clear">Remove override</button>
        <button type="button" class="acc-btn" :disabled="busy" @click="emit('close')">Cancel</button>
        <button type="submit" class="acc-btn acc-btn-primary" :disabled="busy">{{ busy ? 'Saving…' : 'Save' }}</button>
      </div>
    </form>
  </AccessModal>
</template>

<script setup>
import { reactive, ref, computed, onMounted } from 'vue';
import AccessModal from './AccessModal.vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { assignmentBody, assignedFields, validateEnvironment, environmentLabel, sourceLabel } from './helpers.js';
import './access.css';

// Lets an administrator override which project, environment and owner team one
// workload belongs to. It starts from the overrides that already exist (not
// from label-derived values) so saving never turns a label into an override.
const props = defineProps({
  name: { type: String, required: true },
  nodeId: { type: String, default: '' },
  kind: { type: String, default: 'container' },
});
const emit = defineEmits(['saved', 'close']);

const form = reactive({ projectId: '', environment: '', ownerTeamId: '' });
const projects = ref([]);
const teams = ref([]);
const current = ref(null);
const hadOverride = ref(false);
const loading = ref(true);
const loadFailed = ref(false);
const busy = ref(false);
const error = ref('');

const envProblem = computed(() => validateEnvironment(form.environment));

onMounted(async () => {
  const query = new URLSearchParams({ kind: props.kind, name: props.name });
  if (props.nodeId) query.set('node_id', props.nodeId);
  const [ownership, projectList, teamList] = await Promise.all([
    api(`/api/resources/ownership?${query}`),
    api('/api/projects'),
    api('/api/admin/teams'),
  ]);
  if (projectList.ok) projects.value = projectList.data?.projects || [];
  if (teamList.ok) teams.value = teamList.data || [];
  if (ownership.ok && ownership.data?.ownership) {
    current.value = ownership.data.ownership;
    const assigned = assignedFields(current.value);
    Object.assign(form, assigned);
    hadOverride.value = !!(assigned.projectId || assigned.environment || assigned.ownerTeamId);
  } else if (!ownership.ok) {
    // Saving without knowing the current overrides could erase them.
    loadFailed.value = true;
    error.value = ownership.error;
  }
  loading.value = false;
});

const send = async (fields, doneMessage) => {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  const res = await api('/api/resources/assignment', {
    method: 'PUT',
    body: assignmentBody({ kind: props.kind, name: props.name, nodeId: props.nodeId, ...fields }),
  });
  busy.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  showToast('Ownership updated', doneMessage, 'success');
  emit('saved');
};

const save = () => {
  if (envProblem.value) return;
  return send(form, props.name);
};

const clear = () => send({}, `${props.name}: override removed`);
</script>
