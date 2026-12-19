<template>
  <div v-if="report" class="lh-card">
    <div class="lh-header">
      <strong style="color: var(--text-main); font-size: 0.85rem;">Blast Radius</strong>
      <span class="lh-badge" :class="`lh-badge-${blastSeverityColor(report.severity)}`">{{ report.severity || 'low' }}</span>
    </div>
    <div class="lh-subtitle">Shared networks: {{ list(report.shared_networks) }}</div>
    <div class="lh-subtitle">Shared volumes: {{ list(report.shared_volumes) }}</div>
    <div class="lh-subtitle">Affected peers: {{ list(report.affected_peers) }}</div>
    <div class="lh-subtitle">Dependents: {{ list(report.dependent_peers) }}</div>
    <div v-if="report.hidden_peer_count" class="lh-subtitle">+{{ report.hidden_peer_count }} more not visible to your account.</div>
  </div>
</template>

<script setup>
import { ref, watch, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { blastSeverityColor } from './topologyHelpers'

const props = defineProps({ container: { type: Object, default: null } })
const report = ref(null)
let controller = null

const list = (items) => (Array.isArray(items) && items.length ? items.join(', ') : 'none')

watch(
  () => (props.container?.is_remote ? '' : props.container?.id),
  async (id) => {
    controller?.abort()
    report.value = null
    if (!id) return
    const mine = (controller = new AbortController())
    const res = await api(`/api/topology/impact?id=${encodeURIComponent(id)}`, { signal: mine.signal })
    if (mine === controller && res.ok) report.value = res.data
  },
  { immediate: true },
)

onUnmounted(() => controller?.abort())
</script>
