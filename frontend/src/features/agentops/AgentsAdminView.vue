<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">Agent &amp; MCP Governance</h1>
        <p class="lh-subtitle">Tool classifications, rate/destructive budgets, and invocation audit trail.</p>
      </div>
      <button type="button" class="lh-btn" :disabled="loading" @click="load">{{ loading ? 'Refreshing…' : 'Refresh' }}</button>
    </div>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">{{ error }}</div>
    <div v-else-if="loading && !loaded" class="lh-subtitle" role="status">Loading…</div>

    <template v-if="loaded">
      <div v-if="limits.calls || limits.destructive" class="lh-subtitle">
        Budget per agent: {{ limits.calls }} calls/min, {{ limits.destructive }} destructive calls/min.
      </div>

      <div class="lh-grid-3">
        <div v-for="(list, scope) in groupedTools" :key="scope" class="lh-card">
          <div class="lh-badge lh-badge-info" style="align-self: flex-start;">{{ scope }}</div>
          <div v-if="!list.length" class="lh-subtitle">No tools in this scope.</div>
          <div v-for="t in list" :key="t.name" class="lh-row">
            <span class="tool-name">{{ t.name }}</span>
            <span v-if="t.destructive" class="lh-badge lh-badge-danger">destructive</span>
          </div>
        </div>
      </div>

      <div class="lh-card">
        <strong style="color: var(--text-main);">Recent MCP Invocations</strong>
        <div v-if="!activity.length" class="lh-subtitle">No MCP tool invocations recorded yet.</div>
        <div v-for="a in activity" :key="a.id" class="lh-row">
          <div class="activity-main">
            <strong class="tool-name">{{ a.tool_name }}</strong>
            <span class="lh-subtitle" style="margin-left: 0.4rem;">by {{ a.username }} ({{ a.scope }}) · {{ timeAgo(a.created_at) }}</span>
            <div v-if="a.detail && a.detail !== 'ok'" class="lh-subtitle">{{ a.detail }}</div>
          </div>
          <span class="lh-badge" :class="`lh-badge-${decisionBadgeTone(a.decision)}`">{{ formatDecision(a.decision) }}</span>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { timeAgo } from '../_shared/format.js'
import { groupToolsByScope, decisionBadgeTone } from './agentopsHelpers'

const tools = ref([])
const activity = ref([])
const limits = ref({ calls: 0, destructive: 0 })
const loading = ref(false)
const loaded = ref(false)
const error = ref('')
const groupedTools = computed(() => groupToolsByScope(tools.value))
let controller = null

const formatDecision = (d) => String(d || 'unknown').replace(/_/g, ' ')

async function load() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const [tRes, aRes] = await Promise.all([
    api('/api/admin/agents/tools', { signal: mine.signal }),
    api('/api/admin/agents/activity', { signal: mine.signal }),
  ])
  if (mine !== controller) return
  loading.value = false
  const failed = [tRes, aRes].find((r) => !r.ok)
  if (failed) {
    error.value = failed.error || 'Could not load agent governance data.'
    return
  }
  tools.value = tRes.data?.tools || []
  activity.value = aRes.data?.activity || []
  limits.value = {
    calls: aRes.data?.max_calls_per_min || 0,
    destructive: aRes.data?.max_destructive_per_min || 0,
  }
  loaded.value = true
}

onMounted(load)
onUnmounted(() => controller?.abort())
</script>

<style scoped>
.tool-name { color: var(--text-main); font-size: 0.84rem; overflow-wrap: anywhere; }
.activity-main { min-width: 0; }
</style>
