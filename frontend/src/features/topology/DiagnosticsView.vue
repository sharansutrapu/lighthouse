<template>
  <div class="p-6 max-w-4xl mx-auto space-y-6">
    <h1 class="text-2xl font-bold text-white">Network & Volume Diagnostics</h1>

    <div class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
      <div class="text-sm font-semibold text-white">Network Probe (DNS / TCP)</div>
      <div class="grid grid-cols-1 sm:grid-cols-4 gap-2">
        <input v-model="host" placeholder="target host (e.g. google.com)" class="sm:col-span-2 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
        <select v-model="mode" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white">
          <option value="dns">DNS Lookup</option>
          <option value="tcp">TCP Connect</option>
        </select>
        <input v-if="mode === 'tcp'" v-model.number="port" type="number" placeholder="Port" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
      </div>
      <button @click="runProbe" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs">Run Probe</button>
      <pre v-if="probeResult" class="p-3 rounded bg-slate-950 border border-slate-800 text-xs text-slate-200 overflow-x-auto">{{ JSON.stringify(probeResult, null, 2) }}</pre>
    </div>

    <div class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
      <div class="text-sm font-semibold text-white">Read-Only Volume Explorer (Admin)</div>
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
        <input v-model="volume" placeholder="Volume name" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
        <input v-model="volPath" placeholder="/" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
        <button @click="browseVol" class="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs">List Directory</button>
      </div>
      <pre v-if="volOut" class="p-3 rounded bg-slate-950 border border-slate-800 text-xs text-emerald-300 overflow-x-auto">{{ volOut }}</pre>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { api } from '../_shared/api.js'

const host = ref('1.1.1.1')
const mode = ref('dns')
const port = ref(443)
const probeResult = ref(null)

const volume = ref('')
const volPath = ref('/')
const volOut = ref('')

async function runProbe() {
  const res = await api('/api/diagnostics/network', { method: 'POST', body: { target_host: host.value, mode: mode.value, port: port.value } })
  probeResult.value = res.data || { error: res.error }
}

async function browseVol() {
  const qs = new URLSearchParams({ volume: volume.value, path: volPath.value }).toString()
  const res = await api(`/api/admin/volumes/browse?${qs}`)
  volOut.value = res.data?.output || res.error || ''
}
</script>
