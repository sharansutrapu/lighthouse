<template>
  <div class="pst-page animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Runtime detections</h1>
        <p class="subtitle">
          Rules over the Docker event stream that reveal bypasses and risky changes: a <code>docker exec</code> or a container
          created outside LightHouse, privileged or socket-mounting containers, new public ports, restart storms. Each detection
          carries a MITRE ATT&amp;CK for Containers technique, and says whether LightHouse's own audit log accounts for it.
        </p>
      </div>
      <div class="header-actions">
        <button v-if="isAdmin" type="button" class="btn pst-btn-secondary" :aria-expanded="settingsOpen ? 'true' : 'false'" aria-controls="pst-settings" @click="toggleSettings">
          Settings
        </button>
        <button type="button" class="btn pst-btn-secondary" :disabled="loading || refreshing" @click="load()">
          {{ refreshing ? 'Refreshing…' : 'Refresh' }}
        </button>
      </div>
    </div>

    <section v-if="isAdmin && settingsOpen" id="pst-settings" class="pst-panel" aria-labelledby="pst-settings-title">
      <div class="pst-panel-head"><h2 id="pst-settings-title">Registry allow-list</h2></div>
      <p class="pst-dim pst-small" style="margin: 0 0 0.8rem">
        Images pulled, or containers created, from a registry that is not listed here raise a detection (DR-005). One entry per
        line or separated by commas: <code>docker.io</code>, <code>ghcr.io</code>, <code>registry.example.com:5000</code> or
        <code>*.example.com</code>. Leave it empty to switch the rule off.
      </p>
      <div v-if="settingsLoading" class="pst-muted" role="status"><span class="pst-spinner" aria-hidden="true"></span>Loading&hellip;</div>
      <form v-else novalidate @submit.prevent="saveSettings">
        <div class="pst-field">
          <label class="pst-label" for="pst-allowlist">Allowed registries</label>
          <textarea id="pst-allowlist" v-model="allowText" class="pst-input pst-mono" rows="4" spellcheck="false" placeholder="docker.io&#10;ghcr.io"></textarea>
        </div>
        <div v-if="settingsError" class="pst-notice pst-notice-error" role="alert" style="margin-bottom: 0.8rem">{{ settingsError }}</div>
        <button type="submit" class="btn pst-btn-primary" :disabled="settingsSaving">{{ settingsSaving ? 'Saving…' : 'Save allow-list' }}</button>
      </form>
    </section>

    <div v-if="loading && !loaded" class="pst-panel pst-empty" role="status" aria-live="polite">
      <span class="pst-spinner" aria-hidden="true"></span> Loading detections&hellip;
    </div>

    <div v-else-if="loadError && !loaded" class="pst-panel pst-empty" role="alert">
      <h3>Could not load the detections</h3>
      <p>{{ loadError }}</p>
      <button type="button" class="btn pst-btn-primary" @click="load()">Try again</button>
    </div>

    <section v-else class="pst-panel" aria-labelledby="pst-detections-title">
      <div class="pst-panel-head">
        <h2 id="pst-detections-title">Detections</h2>
        <span class="pst-chips" aria-label="Summary">
          <span class="pst-pill">{{ plural(counts.total, 'detection') }}</span>
          <span v-if="counts.new" class="pst-pill pst-pill-warn">{{ counts.new }} new</span>
          <span v-if="counts.outOfBand" class="pst-pill pst-pill-warn">{{ counts.outOfBand }} outside LightHouse</span>
          <span v-if="counts.critical" class="badge badge-error pst-sev-critical">{{ counts.critical }} critical</span>
          <span v-if="counts.high" class="badge badge-error">{{ counts.high }} high</span>
        </span>
      </div>

      <div class="pst-toolbar">
        <div class="pst-field pst-grow">
          <label class="pst-label" for="pst-d-search">Search</label>
          <input id="pst-d-search" v-model="search" class="pst-input" type="search" placeholder="Container, rule, technique or text" autocomplete="off" />
        </div>
        <div class="pst-field">
          <label class="pst-label" for="pst-d-sev">Severity</label>
          <select id="pst-d-sev" v-model="severity" class="pst-input">
            <option value="">All</option>
            <option v-for="s in SEVERITIES" :key="s" :value="s">{{ severityLabel(s) }}</option>
          </select>
        </div>
        <div class="pst-field">
          <label class="pst-label" for="pst-d-status">Status</label>
          <select id="pst-d-status" v-model="status" class="pst-input">
            <option value="all">All</option>
            <option value="new">New</option>
            <option value="acked">Acknowledged</option>
          </select>
        </div>
        <div class="pst-field">
          <label class="pst-label" for="pst-d-since">Period</label>
          <select id="pst-d-since" v-model="since" class="pst-input">
            <option v-for="o in SINCE_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
          </select>
        </div>
        <label class="pst-check">
          <input v-model="outOfBandOnly" type="checkbox" />
          Outside LightHouse only
        </label>
      </div>

      <div v-if="loadError" class="pst-notice pst-notice-error" role="alert" style="margin-bottom: 0.9rem">
        <span>Could not refresh: {{ loadError }}</span>
        <button type="button" class="pst-btn-link" @click="load({ silent: true })">Try again</button>
      </div>

      <div v-if="!visible.length" class="pst-empty">
        <h3>{{ emptyTitle }}</h3>
        <p>{{ emptyText }}</p>
      </div>

      <div v-else class="pst-table-wrap">
        <table class="pst-table pst-table-wide" aria-label="Runtime detections, newest first">
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Detection</th>
              <th scope="col">Subject</th>
              <th scope="col">When</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="d in visible" :key="d.id">
              <td><span class="badge" :class="[severityBadge(d.severity), `pst-sev-${d.severity}`]">{{ severityLabel(d.severity) }}</span></td>
              <td>
                <div class="pst-cell-title">
                  {{ d.title }}
                  <code>{{ d.rule_id }}</code>
                  <a
                    v-if="mitreLink(d)"
                    class="pst-pill"
                    :href="mitreLink(d)"
                    target="_blank"
                    rel="noopener noreferrer"
                    :title="`${d.mitre} ${d.mitre_name || ''} on attack.mitre.org`"
                  >{{ d.mitre }}</a>
                  <span v-else-if="d.mitre" class="pst-pill">{{ d.mitre }}</span>
                </div>
                <div class="pst-detail">{{ d.summary }}</div>
                <div style="margin-top: 0.3rem">
                  <span class="pst-pill" :class="{ 'pst-pill-warn': !d.attributed }">{{ attributionLabel(d) }}</span>
                  <span v-if="d.status === 'acked'" class="pst-pill" style="margin-left: 0.3rem">Acknowledged by {{ d.acked_by }}</span>
                </div>
              </td>
              <td class="pst-subject">
                <router-link v-if="d.subject_kind === 'container' && linkFor(d.subject)" :to="linkFor(d.subject)">{{ d.subject }}</router-link>
                <span v-else class="pst-mono">{{ d.subject }}</span>
              </td>
              <td class="pst-small">
                <div :title="absolute(d.time)">{{ timeAgo(d.time) }}</div>
                <div v-if="d.occurrences > 1" class="pst-muted" :title="absolute(d.last_seen)">&times;{{ d.occurrences }}, last {{ timeAgo(d.last_seen) }}</div>
              </td>
              <td>
                <div class="pst-actions">
                  <button type="button" class="btn pst-btn-secondary pst-btn-sm" @click="open(d)">Evidence</button>
                  <button
                    v-if="d.status === 'new'"
                    type="button"
                    class="btn pst-btn-primary pst-btn-sm"
                    :disabled="!mayAck || acking === d.id"
                    :title="mayAck ? 'Mark as seen' : 'Needs permission to act on containers'"
                    @click="ack(d)"
                  >
                    {{ acking === d.id ? 'Saving…' : 'Acknowledge' }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-if="truncated" class="pst-muted pst-small" style="margin-bottom: 0">Showing the newest {{ detections.length }} of {{ total }} detections.</p>
    </section>

    <PstModal v-if="selected" :title="selected.title" drawer @close="closeDrawer">
      <div class="pst-chips" style="margin-bottom: 0.7rem">
        <span class="badge" :class="[severityBadge(selected.severity), `pst-sev-${selected.severity}`]">{{ severityLabel(selected.severity) }}</span>
        <code class="pst-mono">{{ selected.rule_id }}</code>
        <a v-if="mitreLink(selected)" class="pst-pill" :href="mitreLink(selected)" target="_blank" rel="noopener noreferrer">{{ selected.mitre }} {{ selected.mitre_name }}</a>
        <span v-else-if="selected.mitre" class="pst-pill">{{ selected.mitre }}</span>
      </div>

      <p style="margin-top: 0">{{ selected.summary }}</p>
      <p v-if="ruleDescription(selected)" class="pst-dim">{{ ruleDescription(selected) }}</p>

      <h3 class="pst-subhead">Details</h3>
      <dl class="pst-kv">
        <dt>First seen</dt><dd>{{ absolute(selected.time) }}</dd>
        <dt>Last seen</dt><dd>{{ absolute(selected.last_seen) }}</dd>
        <dt>Occurrences</dt><dd>{{ selected.occurrences }}</dd>
        <dt>{{ selected.subject_kind === 'image' ? 'Image' : 'Container' }}</dt><dd>{{ selected.subject }}</dd>
        <dt>Attribution</dt><dd>{{ attributionLabel(selected) }}</dd>
        <dt>Status</dt>
        <dd>{{ selected.status === 'acked' ? `Acknowledged by ${selected.acked_by} ${timeAgo(selected.acked_at)}` : 'New' }}</dd>
      </dl>

      <h3 class="pst-subhead">Evidence</h3>
      <table v-if="selectedEvidence.length" class="pst-evidence" aria-label="Evidence">
        <tbody>
          <tr v-for="row in selectedEvidence" :key="row.key">
            <th scope="row">{{ row.label }}</th>
            <td>{{ row.value }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="pst-muted pst-small">No further evidence was recorded.</p>
      <p class="pst-muted pst-small">Command arguments, environment variables and credentials are never recorded.</p>

      <template #footer>
        <button type="button" class="btn pst-btn-secondary" @click="closeDrawer">Close</button>
        <button
          v-if="selected.status === 'new' && mayAck"
          type="button"
          class="btn pst-btn-primary"
          :disabled="acking === selected.id"
          @click="ack(selected)"
        >
          {{ acking === selected.id ? 'Saving…' : 'Acknowledge' }}
        </button>
      </template>
    </PstModal>
  </div>
</template>

<script setup>
// Runtime detections, newest first, with a drawer showing the evidence behind
// each one. Visibility is decided by the server: a restricted account never
// receives detections about containers it cannot see.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { api } from '../_shared/api.js';
import { plural, timeAgo } from '../_shared/format.js';
import { sharedState, showToast } from '../../utils/sharedState';
import {
  SEVERITIES,
  SINCE_OPTIONS,
  attributionLabel,
  canAckDetection,
  detectionCounts,
  evidenceRows,
  filterDetections,
  mitreLink,
  parseAllowlist,
  severityBadge,
  severityLabel,
  sortDetections,
  validateAllowlist,
} from './postureHelpers.js';
import PstModal from './PstModal.vue';
import { useContainerLinks } from './useContainerLinks.js';
import './posture.css';

const POLL_MS = 30000;
const { linkFor, refresh: refreshContainers } = useContainerLinks();

const detections = ref([]);
const total = ref(0);
const truncated = ref(false);
const rules = ref([]);
const loading = ref(true);
const refreshing = ref(false);
const loaded = ref(false);
const loadError = ref('');
const acking = ref(0);

const severity = ref('');
const status = ref('all');
const since = ref('7d');
const search = ref('');
const outOfBandOnly = ref(false);
const selected = ref(null);

const settingsOpen = ref(false);
const settingsLoading = ref(false);
const settingsSaving = ref(false);
const settingsError = ref('');
const allowText = ref('');

const user = computed(() => sharedState.currentUser);
const isAdmin = computed(() => !!user.value?.is_admin);
const mayAck = computed(() => canAckDetection(user.value));

const visible = computed(() => sortDetections(filterDetections(detections.value, { search: search.value, outOfBandOnly: outOfBandOnly.value })));
const counts = computed(() => detectionCounts(visible.value));
const selectedEvidence = computed(() => evidenceRows(selected.value?.evidence));

const filtering = computed(() => !!(severity.value || status.value !== 'all' || search.value.trim() || outOfBandOnly.value));
const emptyTitle = computed(() => (filtering.value ? 'No detections match these filters' : 'No detections in this period'));
const emptyText = computed(() =>
  filtering.value
    ? 'Clear the filters, or choose a longer period.'
    : 'Nothing risky or out-of-band was seen on the Docker event stream. Detections appear here as they happen.',
);

const absolute = (value) => {
  const t = Date.parse(value);
  return Number.isNaN(t) ? '' : new Date(t).toLocaleString();
};

const ruleDescription = (d) => rules.value.find((r) => r.id === d.rule_id)?.description || '';

let poll = null;
let alive = true;
let loadSeq = 0;

const load = async ({ silent = false } = {}) => {
  const seq = ++loadSeq;
  if (silent) refreshing.value = true;
  else loading.value = true;
  refreshContainers();
  const params = new URLSearchParams({ since: since.value, limit: '500' });
  if (severity.value) params.set('severity', severity.value);
  if (status.value !== 'all') params.set('status', status.value);
  const res = await api(`/api/detections?${params.toString()}`);
  if (!alive || seq !== loadSeq) return;
  if (res.ok) {
    detections.value = res.data.detections || [];
    total.value = res.data.total || detections.value.length;
    truncated.value = !!res.data.truncated;
    loadError.value = '';
    loaded.value = true;
  } else {
    loadError.value = res.error;
  }
  loading.value = false;
  refreshing.value = false;
};

const loadRules = async () => {
  const res = await api('/api/detections/rules');
  if (alive && res.ok && Array.isArray(res.data)) rules.value = res.data;
};

const ack = async (d) => {
  acking.value = d.id;
  const res = await api(`/api/detections/${encodeURIComponent(d.id)}/ack`, { method: 'POST' });
  acking.value = 0;
  if (res.ok) {
    detections.value = detections.value.map((x) => (x.id === d.id ? res.data : x));
    if (selected.value?.id === d.id) selected.value = res.data;
    showToast('Acknowledged', `${d.title} on ${d.subject}`, 'success');
  } else {
    showToast('Could not acknowledge', res.error, 'error');
    if (res.status === 409 || res.status === 404) await load({ silent: true });
  }
};

const open = (d) => {
  selected.value = d;
};

const closeDrawer = () => {
  selected.value = null;
};

const toggleSettings = async () => {
  settingsOpen.value = !settingsOpen.value;
  if (!settingsOpen.value) return;
  settingsError.value = '';
  settingsLoading.value = true;
  const res = await api('/api/detections/settings');
  settingsLoading.value = false;
  if (res.ok) allowText.value = (res.data.registry_allowlist || []).join('\n');
  else settingsError.value = res.error;
};

const saveSettings = async () => {
  const entries = parseAllowlist(allowText.value);
  settingsError.value = validateAllowlist(entries);
  if (settingsError.value) return;
  settingsSaving.value = true;
  const res = await api('/api/detections/settings', { method: 'PUT', body: { registry_allowlist: entries } });
  settingsSaving.value = false;
  if (res.ok) {
    allowText.value = (res.data.registry_allowlist || []).join('\n');
    showToast('Saved', entries.length ? `${plural(entries.length, 'registry', 'registries')} allowed.` : 'The registry rule is off.', 'success');
  } else {
    settingsError.value = res.error;
  }
};

watch([severity, status, since], () => load({ silent: true }));

onMounted(() => {
  load();
  loadRules();
  poll = setInterval(() => {
    if (!document.hidden && !selected.value) load({ silent: true });
  }, POLL_MS);
});

onBeforeUnmount(() => {
  alive = false;
  clearInterval(poll);
});
</script>
