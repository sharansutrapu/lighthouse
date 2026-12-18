<template>
  <div v-if="visible" class="mb-4 p-4 rounded-lg bg-slate-900/90 border border-indigo-500/30 flex flex-wrap items-center justify-between gap-3">
    <div>
      <div class="text-sm font-semibold text-white">Setup Progress: {{ completed }} / {{ total }} steps complete</div>
      <div class="text-xs text-slate-400">Finish initial hardening, backup, and alert configuration.</div>
    </div>
    <div class="flex items-center gap-2">
      <router-link to="/setup" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs">Open Setup Wizard</router-link>
      <router-link to="/doctor" class="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs">Run Doctor</router-link>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const completed = ref(0)
const total = ref(0)
const dismissed = ref(true)
const visible = computed(() => !dismissed.value && total.value > 0 && completed.value < total.value)

onMounted(async () => {
  const res = await api('/api/setup/status')
  if (res.ok) {
    completed.value = res.data?.completed || 0
    total.value = res.data?.total || 0
    dismissed.value = !!res.data?.dismissed
  }
})
</script>
