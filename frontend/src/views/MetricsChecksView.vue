<template>
  <div class="metrics-page">
    <div class="page-head">
      <div>
        <h1>Uptime Checks</h1>
        <p class="text-mute">HTTP, TCP, and TLS certificate checks with 24h / 7d / 30d uptime tracking.</p>
      </div>
      <button class="btn-primary" @click="load" :disabled="loading">{{ loading ? 'Refreshing...' : 'Refresh' }}</button>
    </div>

    <div v-if="error" class="error-banner" role="alert">{{ error }}</div>
    <div v-else-if="loading && !loaded" class="empty-box">Loading uptime checks...</div>
    <div v-else-if="checks.length === 0" class="empty-box">No uptime checks configured yet. Add labels like <code>lighthouse.check.http</code> or create checks via API.</div>
    <div v-else class="checks-grid">
      <div v-for="chk in checks" :key="chk.id" class="check-card glass">
        <div class="check-top">
          <strong>{{ chk.name }}</strong>
          <span :class="['badge', uptimeBadgeClass(chk.uptime_24h)]">{{ formatUptimePct(chk.uptime_24h) }}</span>
        </div>
        <div class="check-target">{{ chk.kind?.toUpperCase() }} · {{ chk.target }}</div>
        <div class="check-stats">
          <span>24h: {{ formatUptimePct(chk.uptime_24h) }}</span>
          <span>7d: {{ formatUptimePct(chk.uptime_7d) }}</span>
          <span>30d: {{ formatUptimePct(chk.uptime_30d) }}</span>
          <span>Status: {{ chk.last_status || 'unknown' }}</span>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue';
import { apiFetch, getAPIError } from '../utils/apiFetch';
import { formatUptimePct, uptimeBadgeClass } from '../utils/metricsHelpers';

const checks = ref([]);
const loading = ref(false);
const loaded = ref(false);
const error = ref('');
let loadSeq = 0;

const load = async () => {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  try {
    const res = await apiFetch('/api/checks');
    if (!res.ok) throw new Error(await getAPIError(res, `Failed to load checks (HTTP ${res.status})`));
    const data = await res.json();
    if (seq !== loadSeq) return;
    checks.value = Array.isArray(data) ? data : (data.checks || []);
    loaded.value = true;
  } catch (e) {
    if (seq !== loadSeq) return;
    error.value = e?.message || 'Failed to load checks';
  } finally {
    if (seq === loadSeq) loading.value = false;
  }
};

onMounted(load);
</script>

<style scoped>
.metrics-page { padding: 1.5rem; max-width: 1100px; margin: 0 auto; }
.page-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.25rem; }
.btn-primary { padding: 0.45rem 0.9rem; border-radius: 8px; border: none; background: var(--primary); color: #fff; cursor: pointer; }
.btn-primary:disabled { opacity: 0.6; cursor: not-allowed; }
.empty-box, .error-banner { padding: 1rem; border-radius: 10px; border: 1px solid var(--border); }
.checks-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 0.85rem; }
.check-card { padding: 1rem; border-radius: 10px; border: 1px solid var(--border); display: flex; flex-direction: column; gap: 0.45rem; }
.check-top { display: flex; justify-content: space-between; align-items: center; }
.check-target { font-size: 0.8rem; color: var(--text-mute); word-break: break-all; }
.check-stats { display: flex; gap: 0.75rem; font-size: 0.78rem; flex-wrap: wrap; }
.badge { font-size: 0.7rem; font-weight: 700; padding: 0.15rem 0.45rem; border-radius: 999px; }
.badge-success { background: rgba(16,185,129,0.2); color: #34d399; }
.badge-warn { background: rgba(245,158,11,0.2); color: #fbbf24; }
.badge-danger { background: rgba(239,68,68,0.2); color: #f87171; }
.badge-muted { background: rgba(148,163,184,0.2); color: var(--text-mute); }
</style>
