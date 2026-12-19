<template>
  <div class="lh-page">
    <h1 class="lh-title">Network &amp; Volume Diagnostics</h1>

    <form class="lh-card" novalidate @submit.prevent="runProbe">
      <strong style="color: var(--text-main);">Network Probe (DNS / TCP)</strong>
      <div class="lh-grid-3">
        <input v-model="host" placeholder="target host (e.g. 1.1.1.1)" aria-label="Target host" class="lh-input" autocomplete="off" spellcheck="false" :disabled="probing" />
        <select v-model="mode" aria-label="Probe mode" class="lh-input" :disabled="probing">
          <option value="dns">DNS Lookup</option>
          <option value="tcp">TCP Connect</option>
        </select>
        <input v-if="mode === 'tcp'" v-model.number="port" type="number" min="1" max="65535" placeholder="Port" aria-label="Port" class="lh-input" :disabled="probing" />
      </div>
      <div class="lh-actions">
        <button type="submit" class="lh-btn lh-btn-primary" :disabled="probing">{{ probing ? 'Probing…' : 'Run Probe' }}</button>
      </div>
      <div v-if="probeError" class="lh-alert lh-alert-err" role="alert">{{ probeError }}</div>
      <div v-if="probeResult" class="lh-alert" :class="probeResult.ok ? 'lh-alert-ok' : 'lh-alert-err'" role="status">
        <template v-if="probeResult.ok">
          {{ probeResult.mode === 'tcp' ? `Connected to ${probeResult.target_host}:${probeResult.port}` : `Resolved ${probeResult.target_host}` }}
          in {{ probeResult.latency_ms }} ms<template v-if="probeResult.addresses?.length">: {{ probeResult.addresses.join(', ') }}</template>
        </template>
        <template v-else>{{ probeResult.error || 'The probe failed.' }}<template v-if="probeResult.latency_ms != null"> ({{ probeResult.latency_ms }} ms)</template></template>
      </div>
    </form>

    <form v-if="isAdmin" class="lh-card" novalidate @submit.prevent="browseVol">
      <strong style="color: var(--text-main);">Read-Only Volume Explorer (Admin)</strong>
      <div class="lh-grid-3">
        <input v-model="volume" placeholder="Volume name" aria-label="Volume name" class="lh-input" autocomplete="off" spellcheck="false" :disabled="browsing" />
        <input v-model="volPath" placeholder="/" aria-label="Directory path" class="lh-input" autocomplete="off" spellcheck="false" :disabled="browsing" />
        <button type="submit" class="lh-btn" :disabled="browsing">{{ browsing ? 'Listing…' : 'List Directory' }}</button>
      </div>
      <div v-if="volError" class="lh-alert lh-alert-err" role="alert">{{ volError }}</div>
      <pre v-if="volOut" class="lh-code">{{ volOut }}</pre>
    </form>
  </div>
</template>

<script setup>
import { ref, computed, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { sharedState } from '../../utils/sharedState'
import { validateProbe, validateVolumeName } from './topologyHelpers'

const isAdmin = computed(() => !!sharedState.currentUser?.is_admin)

const host = ref('1.1.1.1')
const mode = ref('dns')
const port = ref(443)
const probing = ref(false)
const probeResult = ref(null)
const probeError = ref('')

const volume = ref('')
const volPath = ref('/')
const volOut = ref('')
const volError = ref('')
const browsing = ref(false)
const controller = new AbortController()

async function runProbe() {
  if (probing.value) return
  probeResult.value = null
  probeError.value = validateProbe({ host: host.value, mode: mode.value, port: port.value })
  if (probeError.value) return
  probing.value = true
  const res = await api('/api/diagnostics/network', {
    method: 'POST',
    body: { target_host: host.value.trim(), mode: mode.value, port: mode.value === 'tcp' ? port.value : 0 },
    signal: controller.signal,
  })
  probing.value = false
  if (res.ok) probeResult.value = res.data
  else probeError.value = res.error || 'The probe failed.'
}

async function browseVol() {
  if (browsing.value) return
  volOut.value = ''
  volError.value = validateVolumeName(volume.value)
  if (volError.value) return
  browsing.value = true
  const qs = new URLSearchParams({ volume: volume.value.trim(), path: volPath.value.trim() || '/' }).toString()
  const res = await api(`/api/admin/volumes/browse?${qs}`, { signal: controller.signal })
  browsing.value = false
  if (res.ok) volOut.value = res.data?.output || '(empty)'
  else volError.value = res.error || 'The directory could not be listed.'
}

onUnmounted(() => controller.abort())
</script>
