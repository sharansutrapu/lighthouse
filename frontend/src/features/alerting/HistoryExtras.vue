<template>
  <section v-if="entry" class="al-extras" aria-label="Alert routing and delivery">
    <div v-if="entry.node_id && isHubMode" class="al-row">
      <span class="al-label">Node</span>
      <code class="al-code">{{ entry.node_id }}</code>
    </div>
    <div v-if="entry.incident_id" class="al-row">
      <span class="al-label">Incident</span>
      <span>#{{ entry.incident_id }}</span>
    </div>
    <div v-if="entry.silence_id" class="al-row">
      <span class="al-label">Muted by</span>
      <span>silence #{{ entry.silence_id }}</span>
    </div>

    <div>
      <span class="al-label">Deliveries</span>
      <p v-if="loading" class="al-hint" aria-busy="true">Loading the deliveries…</p>
      <p v-else-if="error" class="al-error" role="alert">{{ error }}</p>
      <p v-else-if="!deliveries.length" class="al-hint">
        {{ isSuppressed(entry)
          ? 'Nothing was sent: this alert was muted.'
          : 'No per-destination record: the alert predates delivery tracking, or no channel was enabled for it.' }}
      </p>
      <ul v-else class="al-deliveries">
        <li v-for="d in deliveries" :key="d.id">
          <span class="badge" :class="deliveryBadgeClass(d.status)">{{ d.status }}</span>
          <strong>{{ deliveryTarget(d) }}</strong>
          <span class="al-sub">{{ plural(d.attempts, 'attempt') }}</span>
          <span v-if="d.error" class="al-why">{{ d.error }}</span>
        </li>
      </ul>
    </div>

    <form class="al-silence-box" @submit.prevent="silence">
      <div class="al-field">
        <label for="al-silence-minutes">Mute this rule on this container</label>
        <select id="al-silence-minutes" v-model.number="minutes" class="al-input">
          <option v-for="d in SILENCE_DURATIONS.slice(0, 7)" :key="d.minutes" :value="d.minutes">{{ d.label }}</option>
        </select>
      </div>
      <button type="submit" class="al-btn" :disabled="silencing">{{ silencing ? 'Muting…' : 'Silence' }}</button>
    </form>
    <p v-if="note" role="status" :class="noteOk ? 'al-ok' : 'al-bad'">{{ note }}</p>
  </section>
</template>

<script setup>
// Extra detail for one alert-history row, mounted into the alert details dialog:
// where it came from, how each delivery went, and a "silence this" shortcut.
import { ref, computed, watch, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { plural } from '../_shared/format.js';
import { showToast, sharedState } from '../../utils/sharedState';
import { SILENCE_DURATIONS, deliveryBadgeClass, deliveryTarget, isSuppressed } from './helpers.js';

const props = defineProps({
  entry: { type: Object, default: null },
});

const isHubMode = computed(() => sharedState.deploymentMode === 'hub');

const deliveries = ref([]);
const loading = ref(false);
const error = ref('');
const minutes = ref(60);
const silencing = ref(false);
const note = ref('');
const noteOk = ref(true);
let sequence = 0;

async function loadDeliveries(entry) {
  const mine = ++sequence;
  deliveries.value = [];
  error.value = '';
  note.value = '';
  if (!entry?.id) {
    loading.value = false;
    return;
  }
  loading.value = true;
  const res = await api(`/api/admin/alerts/history/${encodeURIComponent(entry.id)}/deliveries`);
  if (mine !== sequence) return;
  loading.value = false;
  if (res.ok) deliveries.value = res.data || [];
  else error.value = res.error;
}

async function silence() {
  if (silencing.value || !props.entry?.id) return;
  silencing.value = true;
  note.value = '';
  const res = await api(`/api/admin/alerts/history/${encodeURIComponent(props.entry.id)}/silence`, { method: 'POST', body: { minutes: minutes.value } });
  silencing.value = false;
  noteOk.value = res.ok;
  const ends = res.ok && res.data?.ends_at ? new Date(res.data.ends_at) : null;
  note.value = res.ok ? (ends && !Number.isNaN(ends.getTime()) ? `Muted until ${ends.toLocaleString()}.` : 'Muted.') : res.error;
  if (res.ok) showToast('Muted', 'Matching alerts are silenced', 'success');
}

watch(() => props.entry?.id, () => loadDeliveries(props.entry), { immediate: true });
onBeforeUnmount(() => {
  sequence += 1;
});
</script>

<style scoped src="./alerting.css"></style>
