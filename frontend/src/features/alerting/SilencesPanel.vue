<template>
  <section class="al-panel" aria-label="Alert silences">
    <div class="al-toolbar">
      <div class="al-chips" role="group" aria-label="Filter silences">
        <button
          v-for="f in FILTERS"
          :key="f.id"
          type="button"
          class="al-chip"
          :class="{ active: filter === f.id }"
          :aria-pressed="filter === f.id"
          @click="setFilter(f.id)"
        >
          {{ f.label }}
        </button>
      </div>
      <div class="al-toolbar-actions">
        <button type="button" class="al-btn" :disabled="loading" @click="load()">
          {{ loading ? 'Refreshing…' : 'Refresh' }}
        </button>
        <button type="button" class="al-btn primary" @click="openForm">New silence</button>
      </div>
    </div>
    <p class="al-hint">
      A silence mutes the alerts it matches for a while, during a deploy for example. Muted alerts are still recorded in
      the history, marked as suppressed, but nothing is sent. Ended silences are cleaned up after a week.
    </p>

    <div v-if="error" class="al-state error" role="alert">
      <strong>Could not load silences</strong>
      <span>{{ error }}</span>
      <button type="button" class="al-btn" @click="load()">Try again</button>
    </div>
    <div v-else-if="!loaded" class="al-state" aria-busy="true">Loading silences…</div>
    <div v-else-if="!silences.length" class="al-state">
      <strong>No silences</strong>
      <span>Nothing is muted. Use “New silence”, or “Silence” on a row of the alert history.</span>
    </div>
    <div v-else class="premium-table-container al-table">
      <table class="premium-table" aria-label="Alert silences">
        <thead>
          <tr>
            <th scope="col">Silence</th>
            <th scope="col">Matches</th>
            <th scope="col">Window</th>
            <th scope="col">Created by</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in silences" :key="s.id">
            <td>
              <span class="al-title">{{ s.name }}</span>
              <span v-if="s.reason" class="al-sub">{{ s.reason }}</span>
            </td>
            <td>
              <div class="al-tags">
                <span v-for="(part, i) in silenceSummary(s.matcher, ruleNames)" :key="i" class="al-tag" :title="part">{{ part }}</span>
              </div>
            </td>
            <td>
              <span class="badge" :class="silenceBadgeClass(silenceState(s, now))">{{ STATE_LABELS[silenceState(s, now)] }}</span>
              <span class="al-sub">{{ silenceTiming(s, now) }}</span>
            </td>
            <td>
              {{ s.created_by }}
              <span class="al-sub">{{ timeAgo(s.created_at) }}</span>
            </td>
            <td>
              <button type="button" class="al-btn danger" @click="pendingDelete = s">
                {{ silenceState(s, now) === 'expired' ? 'Remove' : 'End now' }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <Teleport to="body">
      <div v-if="showForm" class="al-overlay" @mousedown.self="closeForm">
        <form ref="formDialog" class="al-dialog" role="dialog" aria-modal="true" aria-labelledby="al-silence-title" tabindex="-1" @submit.prevent="submit">
          <div class="al-dialog-head">
            <div>
              <h3 id="al-silence-title">New silence</h3>
              <span class="al-sub">Every field you fill in must match for an alert to be muted.</span>
            </div>
          </div>
          <div v-if="formError" class="al-error" role="alert">{{ formError }}</div>

          <div class="al-field">
            <label for="al-silence-name">Name <span aria-hidden="true">*</span></label>
            <input id="al-silence-name" ref="nameInput" v-model="form.name" class="al-input" maxlength="120" required placeholder="e.g. Deploy of web" />
          </div>

          <div class="al-grid">
            <div class="al-field">
              <label for="al-silence-container">Container (pattern)</label>
              <input id="al-silence-container" v-model="form.container" class="al-input" maxlength="256" placeholder="^web-.*$" spellcheck="false" />
            </div>
            <div class="al-field">
              <label for="al-silence-rulename">Rule name (pattern)</label>
              <input id="al-silence-rulename" v-model="form.rule_name" class="al-input" maxlength="256" placeholder="(?i)crash" spellcheck="false" />
            </div>
            <div class="al-field">
              <label for="al-silence-node">Node</label>
              <input id="al-silence-node" v-model="form.node_id" class="al-input" maxlength="128" placeholder="exact node id" spellcheck="false" />
            </div>
            <div class="al-field">
              <label for="al-silence-duration">Duration <span aria-hidden="true">*</span></label>
              <select id="al-silence-duration" v-model.number="form.duration_minutes" class="al-input">
                <option v-for="d in SILENCE_DURATIONS" :key="d.minutes" :value="d.minutes">{{ d.label }}</option>
              </select>
            </div>
          </div>

          <fieldset class="al-field" v-if="rules.length">
            <legend class="al-label">Rules</legend>
            <div class="al-rules">
              <label v-for="r in rules" :key="r.id" class="al-rule">
                <input v-model="form.rule_ids" type="checkbox" :value="r.id" />
                {{ r.name }}
              </label>
            </div>
            <small>Leave all unticked to match every rule.</small>
          </fieldset>

          <div class="al-field">
            <label for="al-silence-labels">Container labels</label>
            <textarea id="al-silence-labels" v-model="form.labels" class="al-input" rows="3" placeholder="env=prod&#10;team=billing" spellcheck="false"></textarea>
            <small>One <code>key=value</code> per line; the container must carry all of them.</small>
          </div>

          <div class="al-field">
            <label for="al-silence-reason">Reason</label>
            <input id="al-silence-reason" v-model="form.reason" class="al-input" maxlength="500" placeholder="Why is this being muted?" />
          </div>

          <div class="al-dialog-foot">
            <button type="button" class="al-btn" :disabled="saving" @click="closeForm">Cancel</button>
            <button type="submit" class="al-btn primary" :disabled="saving">{{ saving ? 'Creating…' : 'Create silence' }}</button>
          </div>
        </form>
      </div>

      <div v-if="pendingDelete" class="al-overlay" @mousedown.self="closeDelete">
        <div ref="deleteDialog" class="al-dialog narrow" role="alertdialog" aria-modal="true" aria-labelledby="al-silence-del-title" tabindex="-1">
          <div class="al-dialog-head">
            <h3 id="al-silence-del-title">{{ silenceState(pendingDelete, now) === 'expired' ? 'Remove' : 'End' }} “{{ pendingDelete.name }}”?</h3>
          </div>
          <p class="al-hint">
            {{ silenceState(pendingDelete, now) === 'expired'
              ? 'The silence has already ended; this only removes it from the list.'
              : 'Alerts it matches will be delivered again from now on.' }}
          </p>
          <div class="al-dialog-foot">
            <button ref="cancelDelete" type="button" class="al-btn" :disabled="saving" @click="closeDelete">Cancel</button>
            <button type="button" class="al-btn danger" :disabled="saving" @click="remove">
              {{ saving ? 'Working…' : 'Confirm' }}
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </section>
</template>

<script setup>
// Silences: temporary mutes for alerts that match a rule, container, node or
// label. Managing them is an admin task (the server enforces it).
import { ref, computed, watch, nextTick, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { showToast } from '../../utils/sharedState';
import {
  SILENCE_DURATIONS,
  buildSilenceRequest,
  silenceBadgeClass,
  silenceState,
  silenceSummary,
  silenceTiming,
} from './helpers.js';
import { useDialogKeys } from './dialogFocus.js';

const FILTERS = [
  { id: 'active', label: 'Active' },
  { id: 'pending', label: 'Scheduled' },
  { id: 'expired', label: 'Ended' },
  { id: 'all', label: 'All' },
];
const STATE_LABELS = { active: 'Active', pending: 'Scheduled', expired: 'Ended' };

const filter = ref('active');
const silences = ref([]);
const rules = ref([]);
const loading = ref(false);
const loaded = ref(false);
const error = ref('');
const now = ref(Date.now());
const showForm = ref(false);
const form = ref(emptyForm());
const formError = ref('');
const saving = ref(false);
const pendingDelete = ref(null);
const nameInput = ref(null);
const cancelDelete = ref(null);
const formDialog = ref(null);
const deleteDialog = ref(null);
let sequence = 0;
let timer = null;

const ruleNames = computed(() => Object.fromEntries(rules.value.map((r) => [r.id, r.name])));

// A dialog stays open while its request runs, so the answer has somewhere to show.
function closeForm() {
  if (!saving.value) showForm.value = false;
}

function closeDelete() {
  if (!saving.value) pendingDelete.value = null;
}

useDialogKeys(showForm, formDialog, closeForm);
useDialogKeys(computed(() => !!pendingDelete.value), deleteDialog, closeDelete);

function emptyForm() {
  return { name: '', rule_ids: [], rule_name: '', container: '', node_id: '', labels: '', duration_minutes: 60, reason: '' };
}

async function load() {
  const mine = ++sequence;
  loading.value = true;
  const res = await api(`/api/admin/alerts/silences?state=${encodeURIComponent(filter.value)}&limit=200`);
  if (mine !== sequence) return;
  loading.value = false;
  now.value = Date.now();
  if (res.ok) {
    silences.value = res.data || [];
    error.value = '';
    loaded.value = true;
  } else {
    error.value = res.error;
  }
}

// loadRules only decorates the list with rule names and feeds the form; a
// failure here is not worth an error state.
async function loadRules() {
  const res = await api('/api/admin/alerts/rules');
  if (res.ok) rules.value = res.data || [];
}

function setFilter(id) {
  if (filter.value === id) return;
  filter.value = id;
  silences.value = [];
  loaded.value = false;
  error.value = '';
  load();
}

function openForm() {
  form.value = emptyForm();
  formError.value = '';
  showForm.value = true;
  nextTick(() => nameInput.value?.focus());
}

async function submit() {
  if (saving.value) return;
  const { body, error: invalid } = buildSilenceRequest(form.value);
  if (invalid) {
    formError.value = invalid;
    return;
  }
  saving.value = true;
  const res = await api('/api/admin/alerts/silences', { method: 'POST', body });
  saving.value = false;
  if (!res.ok) {
    formError.value = res.error;
    return;
  }
  showForm.value = false;
  showToast('Silence created', `“${res.data?.name ?? body.name}” is muting matching alerts.`, 'success');
  if (filter.value !== 'active' && filter.value !== 'all') filter.value = 'active';
  load();
}

async function remove() {
  const target = pendingDelete.value;
  if (!target || saving.value) return;
  saving.value = true;
  const res = await api(`/api/admin/alerts/silences/${encodeURIComponent(target.id)}`, { method: 'DELETE' });
  saving.value = false;
  pendingDelete.value = null;
  if (!res.ok) {
    showToast('Error', res.error, 'error');
    return;
  }
  showToast('Done', 'Silence removed', 'success');
  load();
}

watch(pendingDelete, (value) => {
  if (value) nextTick(() => cancelDelete.value?.focus());
});

onMounted(() => {
  load();
  loadRules();
  timer = setInterval(() => (now.value = Date.now()), 30000);
});

onBeforeUnmount(() => {
  clearInterval(timer);
  sequence += 1;
});
</script>

<style scoped src="./alerting.css"></style>
<style scoped>
.al-rules { display: flex; flex-wrap: wrap; gap: 0.4rem 1rem; max-height: 9rem; overflow: auto; padding: 0.4rem 0; }
.al-field .al-rule { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.82rem; font-weight: 600; text-transform: none; letter-spacing: 0; color: var(--text-main); }
fieldset.al-field { border: 0; padding: 0; margin: 0; min-width: 0; }
</style>
