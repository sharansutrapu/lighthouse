<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">Topology &amp; Blast-Radius Map</h1>
        <p class="lh-subtitle">Visible containers, shared networks, volumes, and dependencies.</p>
      </div>
      <div class="lh-actions">
        <router-link to="/diagnostics" class="lh-btn">Network &amp; Volume Doctor</router-link>
        <button type="button" @click="load" :disabled="loading" class="lh-btn lh-btn-primary">{{ loading ? 'Refreshing…' : 'Refresh' }}</button>
      </div>
    </div>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">{{ error }}</div>
    <div v-else-if="loading && !loaded" class="lh-subtitle" role="status">Loading topology…</div>
    <div v-else-if="loaded && !graph.nodes.length" class="lh-subtitle">No containers are visible to your account.</div>

    <template v-if="graph.nodes.length">
      <div class="lh-grid-4">
        <div v-for="(list, kind) in grouped" :key="kind" class="lh-card" style="min-width: 0;">
          <div class="lh-subtitle" style="text-transform: uppercase; font-weight: 700;">{{ kindTitle(kind) }} ({{ list.length }})</div>
          <div v-for="n in list" :key="n.id" class="lh-row">
            <span :title="n.label" style="color: var(--text-main); font-size: 0.82rem; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">{{ n.label }}</span>
            <span v-if="n.hidden_peers" class="lh-badge lh-badge-warn" style="flex-shrink: 0;">+{{ n.hidden_peers }} hidden</span>
            <span v-else-if="n.status" class="lh-badge" style="flex-shrink: 0;">{{ n.status }}</span>
          </div>
        </div>
      </div>

      <div class="lh-card">
        <strong style="color: var(--text-main); font-size: 0.92rem;">Connections ({{ graph.edges.length }})</strong>
        <div v-if="!graph.edges.length" class="lh-subtitle">No connections between the visible resources.</div>
        <div class="lh-grid-2" style="max-height: 320px; overflow-y: auto;">
          <div v-for="e in graph.edges" :key="`${e.source}|${e.target}|${e.kind}|${e.label || ''}`" class="lh-row">
            <span style="color: var(--text-dim); font-size: 0.8rem; min-width: 0; overflow-wrap: anywhere;">{{ labels[e.source] || e.source }} → {{ labels[e.target] || e.target }}<template v-if="e.label"> ({{ e.label }})</template></span>
            <span class="lh-badge lh-badge-info" style="flex-shrink: 0;">{{ e.kind }}</span>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { groupNodesByKind, nodeLabels, kindTitle } from './topologyHelpers'

const graph = ref({ nodes: [], edges: [] })
const loading = ref(true)
const loaded = ref(false)
const error = ref('')
const grouped = computed(() => groupNodesByKind(graph.value.nodes))
const labels = computed(() => nodeLabels(graph.value.nodes))
let controller = null

async function load() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const res = await api('/api/topology', { signal: mine.signal })
  if (mine !== controller) return
  loading.value = false
  if (res.ok) {
    graph.value = { nodes: res.data?.nodes || [], edges: res.data?.edges || [] }
    loaded.value = true
  } else {
    error.value = res.error || 'The topology could not be loaded.'
  }
}

onMounted(load)
onUnmounted(() => controller?.abort())
</script>
