<template>
  <div v-if="report" class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1 text-xs">
    <div class="font-semibold text-white">Blast Radius ({{ report.severity }})</div>
    <div class="text-slate-400">Shared networks: {{ report.shared_networks?.join(', ') || 'none' }}</div>
    <div class="text-slate-400">Shared volumes: {{ report.shared_volumes?.join(', ') || 'none' }}</div>
    <div class="text-slate-400">Dependents: {{ report.dependent_peers?.join(', ') || 'none' }}</div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const props = defineProps({ containerId: String })
const report = ref(null)

onMounted(async () => {
  if (!props.containerId) return
  const res = await api(`/api/topology/impact?id=${encodeURIComponent(props.containerId)}`)
  if (res.ok) report.value = res.data
})
</script>
