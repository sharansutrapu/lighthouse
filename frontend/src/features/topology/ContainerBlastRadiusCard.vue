<template>
  <div v-if="report" class="lh-card">
    <strong style="color: var(--text-main); font-size: 0.85rem;">Blast Radius ({{ report.severity }})</strong>
    <div class="lh-subtitle">Shared networks: {{ report.shared_networks?.join(', ') || 'none' }}</div>
    <div class="lh-subtitle">Shared volumes: {{ report.shared_volumes?.join(', ') || 'none' }}</div>
    <div class="lh-subtitle">Dependents: {{ report.dependent_peers?.join(', ') || 'none' }}</div>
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
