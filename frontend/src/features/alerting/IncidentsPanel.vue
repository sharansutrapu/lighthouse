<template>
  <section class="al-panel" aria-label="Alert incidents">
    <div class="al-toolbar">
      <div class="al-chips" role="group" aria-label="Filter incidents by status">
        <button
          v-for="f in INCIDENT_FILTERS"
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
      <button type="button" class="al-btn" :disabled="loading" @click="load()">
        {{ loading ? 'Refreshing…' : 'Refresh' }}
      </button>
    </div>
    <p class="al-hint">
      Alerts for one container (or node) are grouped into an incident. It resolves when the target recovers or after a
      quiet period with no new alert.
    </p>

    <div v-if="error" class="al-state error" role="alert">
      <strong>Could not load incidents</strong>
      <span>{{ error }}</span>
      <button type="button" class="al-btn" @click="load()">Try again</button>
    </div>
    <div v-else-if="!loaded" class="al-state" aria-busy="true">Loading incidents…</div>
    <div v-else-if="!incidents.length" class="al-state">
      <strong>No {{ filter === 'all' ? '' : `${filter} ` }}incidents</strong>
      <span>Incidents appear here when an alert fires for a container or a node.</span>
    </div>
    <div v-else class="premium-table-container al-table">
      <table class="premium-table" aria-label="Alert incidents">
        <thead>
          <tr>
            <th scope="col">Status</th>
            <th scope="col">Incident</th>
            <th scope="col">Where</th>
            <th scope="col">Alerts</th>
            <th scope="col">Last alert</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="inc in incidents" :key="inc.id">
            <td><span class="badge" :class="incidentStatusClass(inc.status)">{{ inc.status }}</span></td>
            <td>
              <span class="al-title">{{ inc.title }}</span>
              <span class="al-sub">opened {{ timeAgo(inc.first_at) }}</span>
            </td>
            <td><code class="al-code">{{ incidentWhere(inc, isHubMode) }}</code></td>
            <td>{{ inc.alert_count }}</td>
            <td :title="formatStamp(inc.last_at)">{{ timeAgo(inc.last_at) }}</td>
            <td>
              <div class="al-actions">
                <button type="button" class="al-btn" @click="open(inc)">Details</button>
                <button
                  v-if="inc.status === 'open'"
                  type="button"
                  class="al-btn"
                  :disabled="isBusy(inc)"
                  @click="act(inc, 'ack')"
                >
                  Acknowledge
                </button>
                <button
                  v-if="inc.status !== 'resolved'"
                  type="button"
                  class="al-btn"
                  :disabled="isBusy(inc)"
                  @click="act(inc, 'resolve')"
                >
                  Resolve
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <Teleport to="body">
      <div v-if="selected" class="al-overlay" @mousedown.self="close">
        <div ref="dialog" class="al-dialog" role="dialog" aria-modal="true" aria-labelledby="al-incident-title" tabindex="-1">
          <div class="al-dialog-head">
            <div>
              <h3 id="al-incident-title">{{ selected.title }}</h3>
              <span class="al-sub">
                {{ incidentWhere(selected, isHubMode) }} · {{ plural(selected.alert_count, 'alert') }} · opened
                {{ timeAgo(selected.first_at) }}
              </span>
            </div>
            <span class="badge" :class="incidentStatusClass(selected.status)">{{ selected.status }}</span>
          </div>
          <p v-if="selected.status === 'acknowledged'" class="al-hint">
            Acknowledged by {{ selected.acked_by }} {{ timeAgo(selected.acked_at) }}.
          </p>
          <p v-if="selected.status === 'resolved'" class="al-hint">
            Resolved {{ timeAgo(selected.resolved_at) }} ({{ selected.resolve_reason }}<template v-if="selected.resolved_by">, by {{ selected.resolved_by }}</template>).
          </p>
          <div v-if="detailError" class="al-error" role="alert">{{ detailError }}</div>
          <p v-else-if="detailLoading" class="al-hint" aria-busy="true">Loading the timeline…</p>
          <ol v-else class="al-timeline" aria-label="Incident timeline">
            <li v-for="ev in timeline" :key="ev.id">
              <time :datetime="ev.timestamp">{{ formatStamp(ev.timestamp) }}</time>
              <div>
                <span class="al-kind">{{ timelineLabel(ev.kind) }}</span>
                <span v-if="ev.rule_name"> · {{ ev.rule_name }}</span>
                <span v-if="ev.actor" class="al-sub">by {{ ev.actor }}</span>
                <span class="al-sub">{{ ev.message }}</span>
              </div>
            </li>
          </ol>
          <div class="al-dialog-foot">
            <button type="button" class="al-btn" @click="close">Close</button>
            <button
              v-if="selected.status === 'open'"
              type="button"
              class="al-btn"
              :disabled="isBusy(selected)"
              @click="act(selected, 'ack')"
            >
              Acknowledge
            </button>
            <button
              v-if="selected.status !== 'resolved'"
              type="button"
              class="al-btn primary"
              :disabled="isBusy(selected)"
              @click="act(selected, 'resolve')"
            >
              Resolve
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </section>
</template>

<script setup>
// Incidents: the alerts of one container or node, grouped. Anyone with the
// System Health permission can read them (limited to the containers they may
// see) and acknowledge or resolve them; the server decides what each caller gets.
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo, plural } from '../_shared/format.js';
import { showToast, sharedState } from '../../utils/sharedState';
import { INCIDENT_FILTERS, incidentStatusClass, incidentWhere, timelineLabel } from './helpers.js';
import { useDialogKeys } from './dialogFocus.js';

const POLL_MS = 30000;

const isHubMode = computed(() => sharedState.deploymentMode === 'hub');

const filter = ref('active');
const incidents = ref([]);
const loading = ref(false);
const loaded = ref(false);
const error = ref('');
const busyIds = reactive({});
const selected = ref(null);
const timeline = ref([]);
const detailLoading = ref(false);
const detailError = ref('');
const dialog = ref(null);
let sequence = 0;
let detailSequence = 0;
let timer = null;

const isBusy = (incident) => !!busyIds[incident.id];

const formatStamp = (ts) => {
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
};

// load fetches the list; a silent reload (the periodic one) keeps what is on
// screen when it fails instead of replacing it with an error.
async function load(silent = false) {
  const mine = ++sequence;
  if (!silent) loading.value = true;
  const res = await api(`/api/alerts/incidents?status=${encodeURIComponent(filter.value)}&limit=100`);
  if (mine !== sequence) return;
  loading.value = false;
  if (res.ok) {
    incidents.value = res.data || [];
    error.value = '';
    loaded.value = true;
  } else if (!silent || !loaded.value) {
    error.value = res.error;
  }
}

function setFilter(id) {
  if (filter.value === id) return;
  filter.value = id;
  incidents.value = [];
  loaded.value = false;
  error.value = '';
  load();
}

async function open(incident) {
  const mine = ++detailSequence;
  selected.value = incident;
  timeline.value = [];
  detailError.value = '';
  detailLoading.value = true;
  const res = await api(`/api/alerts/incidents/${encodeURIComponent(incident.id)}`);
  if (mine !== detailSequence) return;
  detailLoading.value = false;
  if (res.ok) {
    selected.value = res.data.incident;
    timeline.value = res.data.timeline || [];
  } else {
    detailError.value = res.error;
  }
}

function close() {
  detailSequence += 1;
  selected.value = null;
}

useDialogKeys(computed(() => !!selected.value), dialog, close);

async function act(incident, verb) {
  if (busyIds[incident.id]) return;
  busyIds[incident.id] = true;
  const res = await api(`/api/alerts/incidents/${encodeURIComponent(incident.id)}/${verb}`, { method: 'POST' });
  delete busyIds[incident.id];
  if (!res.ok) {
    showToast('Error', res.error, 'error');
    load(true);
    return;
  }
  showToast('Done', verb === 'ack' ? 'Incident acknowledged' : 'Incident resolved', 'success');
  if (selected.value?.id === incident.id) open(res.data);
  load(true);
}

// The list refreshes on its own, but not while the tab is in the background.
const refreshWhenVisible = () => {
  if (!document.hidden) load(true);
};

onMounted(() => {
  load();
  timer = setInterval(refreshWhenVisible, POLL_MS);
  document.addEventListener('visibilitychange', refreshWhenVisible);
});

onBeforeUnmount(() => {
  clearInterval(timer);
  document.removeEventListener('visibilitychange', refreshWhenVisible);
  sequence += 1;
  detailSequence += 1;
});
</script>

<style scoped src="./alerting.css"></style>
