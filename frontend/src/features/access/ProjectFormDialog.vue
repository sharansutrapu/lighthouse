<template>
  <AccessModal :title="project ? `Edit ${project.name}` : 'New project'" :busy="busy" @close="emit('close')">
    <div v-if="loading" class="acc-state" role="status">
      <div class="acc-spinner"></div>
      Loading the project…
    </div>

    <div v-else-if="loadFailed">
      <div class="acc-banner acc-error" role="alert">{{ error }}</div>
      <div class="acc-modal-actions">
        <button type="button" class="acc-btn" @click="emit('close')">Close</button>
      </div>
    </div>

    <form v-else novalidate @submit.prevent="save">
      <div v-if="error" class="acc-banner acc-error" role="alert" style="margin-bottom: 0.85rem;">{{ error }}</div>

      <div class="acc-form-grid">
        <div class="acc-field">
          <label for="pf-name">Name</label>
          <input
            id="pf-name"
            v-model="form.name"
            class="acc-input"
            maxlength="64"
            autocomplete="off"
            :aria-invalid="errors.name ? 'true' : 'false'"
            :aria-describedby="errors.name ? 'pf-name-error' : undefined"
          />
          <span v-if="errors.name" id="pf-name-error" class="acc-field-error">{{ errors.name }}</span>
        </div>

        <div class="acc-field">
          <label for="pf-tier">Tier</label>
          <select id="pf-tier" v-model="form.tier" class="acc-input">
            <option v-for="t in PROJECT_TIERS" :key="t" :value="t">{{ t ? tierLabel(t) : 'Not set' }}</option>
          </select>
          <span v-if="errors.tier" class="acc-field-error">{{ errors.tier }}</span>
        </div>

        <div class="acc-field">
          <label for="pf-owner">Owner team</label>
          <select id="pf-owner" v-model="form.owner_team_id" class="acc-input">
            <option value="">No owner</option>
            <option v-for="t in teams" :key="t.id" :value="t.id">{{ t.name }}</option>
          </select>
          <span v-if="teamsError" class="acc-field-help">{{ teamsError }}</span>
        </div>

        <div class="acc-field">
          <label for="pf-description">Description</label>
          <input
            id="pf-description"
            v-model="form.description"
            class="acc-input"
            maxlength="500"
            autocomplete="off"
            :aria-invalid="errors.description ? 'true' : 'false'"
          />
          <span v-if="errors.description" class="acc-field-error">{{ errors.description }}</span>
        </div>

        <div v-for="f in urlFields" :key="f.key" class="acc-field acc-span">
          <label :for="`pf-${f.key}`">{{ f.label }}</label>
          <input
            :id="`pf-${f.key}`"
            v-model="form[f.key]"
            class="acc-input"
            type="url"
            inputmode="url"
            autocomplete="off"
            :placeholder="f.placeholder"
            :aria-invalid="errors[f.key] ? 'true' : 'false'"
            :aria-describedby="errors[f.key] ? `pf-${f.key}-error` : undefined"
          />
          <span v-if="errors[f.key]" :id="`pf-${f.key}-error`" class="acc-field-error">{{ errors[f.key] }}</span>
        </div>

        <div class="acc-field acc-span">
          <label for="pf-runbook">Runbook notes</label>
          <textarea
            id="pf-runbook"
            v-model="form.runbook_markdown"
            class="acc-input"
            rows="6"
            placeholder="Who to call, how to restart, where the dashboards are…"
            :aria-invalid="errors.runbook_markdown ? 'true' : 'false'"
          ></textarea>
          <span class="acc-field-help">Shown as plain text next to the project's containers.</span>
          <span v-if="errors.runbook_markdown" class="acc-field-error">{{ errors.runbook_markdown }}</span>
        </div>
      </div>

      <div class="acc-modal-actions">
        <button type="button" class="acc-btn" :disabled="busy" @click="emit('close')">Cancel</button>
        <button type="submit" class="acc-btn acc-btn-primary" :disabled="busy">{{ busy ? 'Saving…' : 'Save project' }}</button>
      </div>
    </form>
  </AccessModal>
</template>

<script setup>
import { reactive, ref, onMounted } from 'vue';
import AccessModal from './AccessModal.vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { PROJECT_TIERS, tierLabel, emptyProjectForm, projectToForm, validateProjectForm, projectFormToBody } from './helpers.js';
import './access.css';

// Creates a project or edits one. The project list leaves the runbook notes
// out, so an edit starts by loading the whole project: saving the list's copy
// would wipe the notes.
const props = defineProps({ project: { type: Object, default: null } });
const emit = defineEmits(['saved', 'close']);

const urlFields = [
  { key: 'runbook_url', label: 'Runbook link', placeholder: 'https://wiki.example.com/runbooks/shop' },
  { key: 'repo_url', label: 'Repository link', placeholder: 'https://git.example.com/team/shop' },
  { key: 'dashboard_url', label: 'Dashboard link', placeholder: 'https://grafana.example.com/d/shop' },
];

const form = reactive(emptyProjectForm());
const errors = ref({});
const error = ref('');
const teams = ref([]);
const teamsError = ref('');
const loading = ref(!!props.project);
const loadFailed = ref(false);
const busy = ref(false);

onMounted(async () => {
  const [teamList, detail] = await Promise.all([
    api('/api/admin/teams'),
    props.project ? api(`/api/projects/${encodeURIComponent(props.project.id)}`) : Promise.resolve(null),
  ]);
  if (teamList.ok) teams.value = teamList.data || [];
  else teamsError.value = 'The team list could not be loaded, so the owner cannot be changed now.';
  if (detail) {
    // Saving a form that failed to load would overwrite the project with blanks.
    if (detail.ok && detail.data?.project) Object.assign(form, projectToForm(detail.data.project));
    else {
      loadFailed.value = true;
      error.value = detail.error || 'The project could not be loaded.';
    }
    loading.value = false;
  }
});

const save = async () => {
  if (busy.value) return;
  errors.value = validateProjectForm(form);
  if (Object.keys(errors.value).length) {
    error.value = 'Fix the highlighted fields and try again.';
    return;
  }
  busy.value = true;
  error.value = '';
  const body = projectFormToBody(form);
  const res = props.project
    ? await api(`/api/projects/${encodeURIComponent(props.project.id)}`, { method: 'PUT', body })
    : await api('/api/projects', { method: 'POST', body });
  busy.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  showToast('Project saved', body.name, 'success');
  emit('saved', res.data);
};
</script>
