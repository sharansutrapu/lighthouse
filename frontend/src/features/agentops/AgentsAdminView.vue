<template>
  <div class="lh-page">
    <div>
      <h1 class="lh-title">Agent &amp; MCP Governance</h1>
      <p class="lh-subtitle">Tool classifications, rate/destructive budgets, and invocation audit trail.</p>
    </div>

    <div class="lh-grid-3">
      <div v-for="(list, scope) in groupedTools" :key="scope" class="lh-card">
        <div class="lh-badge lh-badge-info" style="align-self: flex-start;">{{ scope }}</div>
        <div v-for="t in list" :key="t.name" class="lh-row">
          <span style="color: var(--text-main); font-size: 0.82rem;">{{ t.name }}</span>
          <span v-if="t.destructive" class="lh-badge lh-badge-danger">destructive</span>
        </div>
      </div>
    </div>

    <div class="lh-card">
      <strong style="color: var(--text-main);">Recent MCP Invocations</strong>
      <div v-if="!activity.length" class="lh-subtitle">No MCP tool invocations recorded yet.</div>
      <div v-for="a in activity" :key="a.id" class="lh-row">
        <div>
          <strong style="color: var(--text-main); font-size: 0.84rem;">{{ a.tool_name }}</strong>
          <span class="lh-subtitle" style="margin-left: 0.4rem;">by {{ a.username }} ({{ a.scope }})</span>
        </div>
        <span class="lh-badge" :class="a.decision === 'allowed' ? 'lh-badge-ok' : 'lh-badge-warn'">{{ a.decision }}</span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../_shared/api.js'
import { groupToolsByScope } from './agentopsHelpers'

const tools = ref([])
const activity = ref([])
const groupedTools = computed(() => groupToolsByScope(tools.value))

onMounted(async () => {
  const [tRes, aRes] = await Promise.all([api('/api/admin/agents/tools'), api('/api/admin/agents/activity')])
  if (tRes.ok) tools.value = tRes.data?.tools || []
  if (aRes.ok) activity.value = aRes.data?.activity || []
})
</script>
