<template>
  <div class="p-6 max-w-6xl mx-auto space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-bold text-white">Topology & Blast-Radius Map</h1>
        <p class="text-sm text-slate-400">Visible containers, shared networks, volumes, and dependencies.</p>
      </div>
      <div class="flex gap-2">
        <router-link to="/diagnostics" class="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm">Network & Volume Doctor</router-link>
        <button @click="load" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-sm">Refresh</button>
      </div>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
      <div v-for="(list, kind) in grouped" :key="kind" class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
        <div class="text-xs font-semibold uppercase text-slate-400">{{ kind }}s ({{ list.length }})</div>
        <div v-for="n in list" :key="n.id" class="p-2 rounded bg-slate-950 border border-slate-800 text-xs flex items-center justify-between">
          <span class="text-white truncate">{{ n.label }}</span>
          <span v-if="n.hidden_peers" class="text-[10px] text-amber-300">+{{ n.hidden_peers }} hidden</span>
          <span v-else-if="n.status" class="text-[10px] text-slate-400">{{ n.status }}</span>
        </div>
      </div>
    </div>

    <div class="p-4 rounded-xl bg-slate-900 border border-slate-800">
      <div class="text-sm font-semibold text-white mb-2">Connections ({{ graph.edges.length }})</div>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-2 max-h-80 overflow-y-auto">
        <div v-for="(e, idx) in graph.edges" :key="idx" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs text-slate-300 flex items-center justify-between">
          <span>{{ e.source }} → {{ e.target }}</span>
          <span class="px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300">{{ e.kind }}</span>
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
