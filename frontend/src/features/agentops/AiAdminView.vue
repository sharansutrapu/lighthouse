<template>
  <div class="lh-page">
    <div>
      <h1 class="lh-title">AI Assists &amp; History</h1>
      <p class="lh-subtitle">Rule-first diagnostics with optional OpenAI-compatible enrichment (30-day retention).</p>
    </div>

    <div v-if="cfg" class="lh-card" style="flex-direction: row; flex-wrap: wrap; gap: 1.5rem;">
      <span class="lh-subtitle">LLM Enabled: <strong style="color: var(--text-main);">{{ cfg.enabled ? 'Yes' : 'Rule-First Only' }}</strong></span>
      <span class="lh-subtitle">Model: <strong style="color: var(--text-main);">{{ cfg.model || 'default' }}</strong></span>
      <span class="lh-subtitle">Retention: <strong style="color: var(--text-main);">{{ cfg.retention_days }} days</strong></span>
    </div>

    <div class="lh-card">
      <div v-for="h in history" :key="h.id" class="lh-row" style="flex-direction: column; align-items: stretch;">
        <div class="lh-header">
          <strong style="color: var(--text-main); font-size: 0.85rem;">{{ h.assist }}</strong>
          <span class="lh-subtitle">{{ h.username }} · {{ h.used_llm ? 'LLM' : 'Rule' }}</span>
        </div>
        <div style="font-size: 0.82rem; color: var(--text-dim);">{{ h.summary }}</div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const cfg = ref(null)
const history = ref([])

onMounted(async () => {
  const [cRes, hRes] = await Promise.all([api('/api/admin/ai/config'), api('/api/admin/ai/history')])
  if (cRes.ok) cfg.value = cRes.data
  if (hRes.ok) history.value = hRes.data?.history || []
})
</script>
