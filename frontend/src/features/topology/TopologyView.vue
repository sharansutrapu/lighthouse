<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">Topology &amp; Blast-Radius Map</h1>
        <p class="lh-subtitle">Visible containers, shared networks, volumes, and dependencies.</p>
      </div>
      <div class="lh-actions">
        <router-link to="/diagnostics" class="lh-btn">Network &amp; Volume Doctor</router-link>
        <button @click="load" class="lh-btn lh-btn-primary">Refresh</button>
      </div>
    </div>

    <div class="lh-grid-4">
      <div v-for="(list, kind) in grouped" :key="kind" class="lh-card">
        <div class="lh-subtitle" style="text-transform: uppercase; font-weight: 700;">{{ kind }}s ({{ list.length }})</div>
        <div v-for="n in list" :key="n.id" class="lh-row">
          <span style="color: var(--text-main); font-size: 0.82rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">{{ n.label }}</span>
          <span v-if="n.hidden_peers" class="lh-badge lh-badge-warn">+{{ n.hidden_peers }} hidden</span>
          <span v-else-if="n.status" class="lh-badge">{{ n.status }}</span>
        </div>
      </div>
    </div>

    <div class="lh-card">
      <strong style="color: var(--text-main); font-size: 0.92rem;">Connections ({{ graph.edges.length }})</strong>
      <div class="lh-grid-2" style="max-height: 320px; overflow-y: auto;">
        <div v-for="(e, idx) in graph.edges" :key="idx" class="lh-row">
          <span style="color: var(--text-dim); font-size: 0.8rem;">{{ e.source }} → {{ e.target }}</span>
          <span class="lh-badge lh-badge-info">{{ e.kind }}</span>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../_shared/api.js'
import { groupNodesByKind } from './topologyHelpers'

const graph = ref({ nodes: [], edges: [] })
const grouped = computed(() => groupNodesByKind(graph.value.nodes))

async function load() {
  const res = await api('/api/topology')
  if (res.ok) graph.value = res.data || { nodes: [], edges: [] }
}

onMounted(load)
</script>
