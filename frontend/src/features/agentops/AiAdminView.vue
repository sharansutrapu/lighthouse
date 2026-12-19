<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">AI Assists &amp; History</h1>
        <p class="lh-subtitle">Rule-first diagnostics with optional OpenAI-compatible enrichment (30-day retention).</p>
      </div>
      <button type="button" class="lh-btn" :disabled="loading" @click="load">{{ loading ? 'Refreshing…' : 'Refresh' }}</button>
    </div>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">{{ error }}</div>
    <div v-else-if="loading && !loaded" class="lh-subtitle" role="status">Loading…</div>

    <div v-if="cfg" class="lh-card" style="flex-direction: row; flex-wrap: wrap; gap: 1.5rem;">
      <span class="lh-subtitle">LLM Enabled: <strong style="color: var(--text-main);">{{ cfg.enabled ? 'Yes' : 'Rule-First Only' }}</strong></span>
      <span class="lh-subtitle">Model: <strong style="color: var(--text-main);">{{ cfg.model || 'default' }}</strong></span>
      <span class="lh-subtitle">Retention: <strong style="color: var(--text-main);">{{ cfg.retention_days }} days</strong></span>
      <span v-if="cfg.enabled" class="lh-subtitle">Endpoint: <strong style="color: var(--text-main);">{{ cfg.base_url_set ? 'configured' : 'missing' }}</strong></span>
      <span v-if="cfg.enabled" class="lh-subtitle">API key: <strong style="color: var(--text-main);">{{ cfg.api_key_set ? 'set' : 'missing' }}</strong></span>
    </div>

    <div v-if="loaded" class="lh-card">
      <div v-if="!history.length" class="lh-subtitle">No AI assists have been used yet.</div>
      <div v-for="h in history" :key="h.id" class="lh-row" style="flex-direction: column; align-items: stretch;">
        <div class="lh-header">
          <strong style="color: var(--text-main); font-size: 0.85rem;">{{ h.assist }}<template v-if="h.target"> · {{ h.target }}</template></strong>
          <span class="lh-subtitle">{{ h.username }} · {{ h.used_llm ? 'LLM' : 'Rule' }} · {{ timeAgo(h.created_at) }}</span>
        </div>
        <div style="font-size: 0.82rem; color: var(--text-dim); overflow-wrap: anywhere;">{{ h.summary }}</div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { timeAgo } from '../_shared/format.js'

const cfg = ref(null)
const history = ref([])
const loading = ref(false)
const loaded = ref(false)
const error = ref('')
let controller = null

async function load() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const [cRes, hRes] = await Promise.all([
    api('/api/admin/ai/config', { signal: mine.signal }),
    api('/api/admin/ai/history', { signal: mine.signal }),
  ])
  if (mine !== controller) return
  loading.value = false
  const failed = [cRes, hRes].find((r) => !r.ok)
  if (failed) {
    error.value = failed.error || 'Could not load AI assist data.'
    return
  }
  cfg.value = cRes.data
  history.value = hRes.data?.history || []
  loaded.value = true
}

onMounted(load)
onUnmounted(() => controller?.abort())
</script>
