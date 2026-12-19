<template>
  <div class="metrics-page">
    <div class="page-head">
      <div>
        <h1>Capacity Advisor</h1>
        <p class="text-mute">Right-sizing recommendations (p50/p95/p99) and disk growth forecasting.</p>
      </div>
      <button class="btn-primary" @click="load" :disabled="loading">{{ loading ? 'Refreshing...' : 'Refresh' }}</button>
    </div>

    <div v-if="error" class="error-banner" role="alert">{{ error }}</div>
    <div v-else-if="loading && !loaded" class="empty-box">Loading capacity advice...</div>
    <template v-else>
      <div class="forecast-card glass">
        <h3>Disk Forecast</h3>
        <p v-if="forecastError" class="text-mute">{{ forecastError }}</p>
        <p v-else>{{ formatForecastLabel(forecast) }}</p>
      </div>

      <div class="advice-table glass">
        <table>
          <thead>
            <tr>
              <th>Container</th>
              <th>Action</th>
              <th>Current Limit</th>
              <th>Suggested Limit</th>
              <th>Recommendation</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in containers" :key="item.container_id || item.name">
              <td>{{ item.name }}</td>
                      <td>{{ item.status || 'optimal' }}</td>
                      <td>{{ item.mem_limit_bytes > 0 ? formatMemoryMB(item.mem_limit_bytes) : 'Unbounded' }}</td>
                      <td>{{ formatMemoryMBValue(item.suggested_mem_mb) }}</td>
              <td>{{ item.recommendation || '—' }}</td>
            </tr>
            <tr v-if="containers.length === 0">
              <td colspan="5" class="text-mute">No container sizing recommendations yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue';
import { apiFetch, getAPIError } from '../utils/apiFetch';
import { formatForecastLabel, formatMemoryMB, formatMemoryMBValue } from '../utils/metricsHelpers';

const containers = ref([]);
const forecast = ref(null);
const forecastError = ref('');
const loading = ref(false);
const loaded = ref(false);
const error = ref('');
let loadSeq = 0;

const load = async () => {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  try {
    const [cRes, fRes] = await Promise.all([
      apiFetch('/api/capacity/containers'),
      apiFetch('/api/capacity/forecast'),
    ]);
    if (!cRes.ok) throw new Error(await getAPIError(cRes, `Failed to load capacity advisor (HTTP ${cRes.status})`));
    const cData = await cRes.json();
    let fData = null;
    let fError = '';
    if (fRes.ok) {
      fData = (await fRes.json())?.forecast ?? null;
    } else {
      fError = fRes.status === 403 ? 'Disk forecast requires system health access.' : await getAPIError(fRes, 'Disk forecast is unavailable.');
    }
    if (seq !== loadSeq) return;
    containers.value = Array.isArray(cData) ? cData : (cData.containers || []);
    forecast.value = fData;
    forecastError.value = fError;
    loaded.value = true;
  } catch (e) {
    if (seq !== loadSeq) return;
    error.value = e?.message || 'Failed to load capacity advisor';
  } finally {
    if (seq === loadSeq) loading.value = false;
  }
};

onMounted(load);
</script>

<style scoped>
.metrics-page { padding: 1.5rem; max-width: 1100px; margin: 0 auto; display: flex; flex-direction: column; gap: 1rem; }
.page-head { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
.btn-primary { padding: 0.45rem 0.9rem; border-radius: 8px; border: none; background: var(--primary); color: #fff; cursor: pointer; }
.btn-primary:disabled { opacity: 0.6; cursor: not-allowed; }
.empty-box, .error-banner { padding: 1rem; border-radius: 10px; border: 1px solid var(--border); }
.forecast-card, .advice-table { padding: 1rem; border-radius: 10px; border: 1px solid var(--border); }
.advice-table { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
th, td { text-align: left; padding: 0.55rem 0.6rem; border-bottom: 1px solid var(--border); }
</style>
