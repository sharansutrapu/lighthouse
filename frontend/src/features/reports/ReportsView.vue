<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">Operations Reports</h1>
        <p class="lh-subtitle">Availability, incidents, changes, security scans, backups, and capacity.</p>
      </div>
      <div class="lh-actions">
        <select v-model="windowVal" @change="load" class="lh-input">
          <option value="24h">24h</option>
          <option value="7d">7d</option>
          <option value="30d">30d</option>
        </select>
        <a :href="`/api/reports/preview?format=csv&window=${windowVal}`" class="lh-btn">Export CSV</a>
        <a :href="`/api/reports/preview?format=html&window=${windowVal}`" target="_blank" class="lh-btn lh-btn-primary">Printable HTML</a>
      </div>
    </div>

    <div v-if="report" class="lh-grid-2">
      <div v-for="s in report.sections" :key="s.id" class="lh-card">
        <strong style="color: var(--text-main); font-size: 0.92rem;">{{ s.title }}</strong>
        <div class="lh-subtitle">{{ s.summary }}</div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const windowVal = ref('7d')
const report = ref(null)

async function load() {
  const res = await api(`/api/reports/preview?window=${encodeURIComponent(windowVal.value)}`)
  if (res.ok) report.value = res.data
}

onMounted(load)
</script>
