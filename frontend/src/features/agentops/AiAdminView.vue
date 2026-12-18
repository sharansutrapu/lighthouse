<template>
  <div class="p-6 max-w-4xl mx-auto space-y-6">
    <div>
      <h1 class="text-2xl font-bold text-white">AI Assists & History</h1>
      <p class="text-sm text-slate-400">Rule-first diagnostics with optional OpenAI-compatible enrichment (30-day retention).</p>
    </div>

    <div v-if="cfg" class="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-300 flex flex-wrap gap-4">
      <span>LLM Enabled: <strong class="text-white">{{ cfg.enabled ? 'Yes' : 'Rule-First Only' }}</strong></span>
      <span>Model: <strong class="text-white">{{ cfg.model || 'default' }}</strong></span>
      <span>Retention: <strong class="text-white">{{ cfg.retention_days }} days</strong></span>
    </div>

    <div class="space-y-2">
      <div v-for="h in history" :key="h.id" class="p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs space-y-1">
        <div class="flex items-center justify-between">
          <span class="font-semibold text-white">{{ h.assist }}</span>
          <span class="text-slate-400">{{ h.username }} · {{ h.used_llm ? 'LLM' : 'Rule' }}</span>
        </div>
        <div class="text-slate-300">{{ h.summary }}</div>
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
