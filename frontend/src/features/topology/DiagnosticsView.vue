<template>
  <div class="lh-page">
    <h1 class="lh-title">Network &amp; Volume Diagnostics</h1>

    <div class="lh-card">
      <strong style="color: var(--text-main);">Network Probe (DNS / TCP)</strong>
      <div class="lh-grid-3">
        <input v-model="host" placeholder="target host (e.g. 1.1.1.1)" class="lh-input" />
        <select v-model="mode" class="lh-input">
          <option value="dns">DNS Lookup</option>
          <option value="tcp">TCP Connect</option>
        </select>
        <input v-if="mode === 'tcp'" v-model.number="port" type="number" placeholder="Port" class="lh-input" />
      </div>
      <div class="lh-actions">
        <button @click="runProbe" class="lh-btn lh-btn-primary">Run Probe</button>
      </div>
      <pre v-if="probeResult" class="lh-code">{{ JSON.stringify(probeResult, null, 2) }}</pre>
    </div>

    <div class="lh-card">
      <strong style="color: var(--text-main);">Read-Only Volume Explorer (Admin)</strong>
      <div class="lh-grid-3">
        <input v-model="volume" placeholder="Volume name" class="lh-input" />
        <input v-model="volPath" placeholder="/" class="lh-input" />
        <button @click="browseVol" class="lh-btn">List Directory</button>
      </div>
      <pre v-if="volOut" class="lh-code">{{ volOut }}</pre>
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
