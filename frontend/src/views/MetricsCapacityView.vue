<template>
  <div class="metrics-page">
    <div class="page-head">
      <div>
        <h1>Capacity Advisor</h1>
        <p class="text-mute">Right-sizing recommendations (p50/p95/p99) and disk growth forecasting.</p>
      </div>
      <button class="btn-primary" @click="load" :disabled="loading">Refresh</button>
    </div>

    <div v-if="error" class="error-banner">{{ error }}</div>
    <template v-else>
      <div class="forecast-card glass">
        <h3>Disk Forecast</h3>
        <p>{{ formatForecastLabel(forecast) }}</p>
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
              <td>{{ item.action || 'ok' }}</td>
              <td>{{ formatMemoryMB(item.current_mem_limit) }}</td>
              <td>{{ formatMemoryMB(item.suggested_mem_limit) }}</td>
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
import { apiFetch } from '../utils/apiFetch';
import { formatForecastLabel, formatMemoryMB } from '../utils/metricsHelpers';

const containers = ref([]);
const forecast = ref(null);
const loading = ref(false);
const error = ref('');

const load = async () => {
  loading.value = true;
  error.value = '';
  try {
    const [cRes, fRes] = await Promise.all([
      apiFetch('/api/capacity/containers'),
      apiFetch('/api/capacity/forecast'),
    ]);
    if (!cRes.ok) throw new Error(`HTTP ${cRes.status}`);
    const cData = await cRes.json();
    containers.value = Array.isArray(cData) ? cData : (cData.containers || []);
    if (fRes.ok) forecast.value = await fRes.json();
  } catch (e) {
    error.value = e?.message || 'Failed to load capacity advisor';
  } finally {
    loading.value = false;
  }
};

onMounted(load);
</script>

<style scoped>
.metrics-page { padding: 1.5rem; max-width: 1100px; margin: 0 auto; display: flex; flex-direction: column; gap: 1rem; }
.page-head { display: flex; justify-content: space-between; align-items: center; }
.btn-primary { padding: 0.45rem 0.9rem; border-radius: 8px; border: none; background: var(--primary); color: #fff; cursor: pointer; }
.forecast-card, .advice-table { padding: 1rem; border-radius: 10px; border: 1px solid var(--border); }
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
th, td { text-align: left; padding: 0.55rem 0.6rem; border-bottom: 1px solid var(--border); }
</style>
