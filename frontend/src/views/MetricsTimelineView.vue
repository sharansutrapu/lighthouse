<template>
  <div class="metrics-page">
    <div class="page-head">
      <div>
        <h1>Events Timeline</h1>
        <p class="text-mute">Chronological container, deploy, alert, and audit events across your fleet.</p>
      </div>
      <div class="filters-row">
        <input v-model="subjectFilter" class="input-field" placeholder="Container or subject..." @keyup.enter="load" />
        <select v-model="kindFilter" class="input-field" @change="load">
          <option value="">All kinds</option>
          <option value="docker">Docker</option>
          <option value="deploy">Deploy</option>
          <option value="alert">Alert</option>
          <option value="audit">Audit</option>
        </select>
        <button class="btn-primary" @click="load" :disabled="loading">Refresh</button>
      </div>
    </div>

    <div v-if="error" class="error-banner">{{ error }}</div>
    <div v-else-if="loading" class="empty-box">Loading timeline...</div>
    <div v-else-if="events.length === 0" class="empty-box">No timeline events found for this filter.</div>
    <div v-else class="timeline-list">
      <div v-for="ev in events" :key="`${ev.id || ev.time}-${ev.title}`" class="timeline-row glass">
        <span :class="['sev-pill', `sev-${ev.severity || 'info'}`]">{{ (ev.kind || 'event').toUpperCase() }}</span>
        <div class="tl-body">
          <div class="tl-title">{{ ev.title }}</div>
          <div class="tl-meta">
            <span>{{ ev.subject || 'system' }}</span>
            <span v-if="ev.node_id">· {{ ev.node_id }}</span>
            <span>· {{ formatTime(ev.time) }}</span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue';
import { apiFetch } from '../utils/apiFetch';

const events = ref([]);
const subjectFilter = ref('');
const kindFilter = ref('');
const loading = ref(false);
const error = ref('');

const formatTime = (t) => (t ? new Date(t).toLocaleString() : '—');

const load = async () => {
  loading.value = true;
  error.value = '';
  try {
    const qs = new URLSearchParams();
    if (subjectFilter.value.trim()) qs.set('subject', subjectFilter.value.trim());
    if (kindFilter.value) qs.set('kinds', kindFilter.value);
    qs.set('limit', '150');
    const res = await apiFetch(`/api/timeline?${qs.toString()}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    events.value = Array.isArray(data) ? data : (data.events || []);
  } catch (e) {
    error.value = e?.message || 'Failed to load timeline';
  } finally {
    loading.value = false;
  }
};

onMounted(load);
</script>

<style scoped>
.metrics-page { padding: 1.5rem; max-width: 1100px; margin: 0 auto; }
.page-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.25rem; }
.filters-row { display: flex; gap: 0.5rem; flex-wrap: wrap; }
.input-field { padding: 0.45rem 0.7rem; border-radius: 8px; border: 1px solid var(--border); background: var(--bg-input); color: var(--text-main); }
.btn-primary { padding: 0.45rem 0.9rem; border-radius: 8px; border: none; background: var(--primary); color: #fff; cursor: pointer; }
.timeline-list { display: flex; flex-direction: column; gap: 0.6rem; }
.timeline-row { display: flex; align-items: center; gap: 0.85rem; padding: 0.75rem 1rem; border-radius: 10px; border: 1px solid var(--border); }
.sev-pill { font-size: 0.65rem; font-weight: 700; padding: 0.2rem 0.5rem; border-radius: 999px; background: rgba(99,102,241,0.18); }
.sev-error, .sev-critical { background: rgba(239,68,68,0.2); color: #f87171; }
.sev-warn { background: rgba(245,158,11,0.2); color: #fbbf24; }
.tl-title { font-weight: 600; }
.tl-meta { font-size: 0.78rem; color: var(--text-mute); display: flex; gap: 0.4rem; }
.empty-box, .error-banner { padding: 1rem; border-radius: 10px; border: 1px solid var(--border); }
</style>
