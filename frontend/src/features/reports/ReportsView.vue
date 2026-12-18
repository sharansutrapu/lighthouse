<template>
  <div class="p-6 max-w-5xl mx-auto space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-2xl font-bold text-white">Operations Reports</h1>
        <p class="text-sm text-slate-400">Availability, incidents, changes, security scans, backups, and capacity.</p>
      </div>
      <div class="flex items-center gap-2">
        <select v-model="windowVal" @change="load" class="px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-sm text-white">
          <option value="24h">24h</option>
          <option value="7d">7d</option>
          <option value="30d">30d</option>
        </select>
        <a :href="`/api/reports/preview?format=csv&window=${windowVal}`" class="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm">Export CSV</a>
        <a :href="`/api/reports/preview?format=html&window=${windowVal}`" target="_blank" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-sm">Printable HTML</a>
      </div>
    </div>

    <div v-if="report" class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div v-for="s in report.sections" :key="s.id" class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
        <div class="text-sm font-semibold text-white">{{ s.title }}</div>
        <div class="text-xs text-slate-300">{{ s.summary }}</div>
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
