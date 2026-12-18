<template>
  <div class="p-6 max-w-5xl mx-auto space-y-6">
    <div>
      <h1 class="text-2xl font-bold text-white">Agent & MCP Governance</h1>
      <p class="text-sm text-slate-400">Tool classifications, rate/destructive budgets, and invocation audit trail.</p>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
      <div v-for="(list, scope) in groupedTools" :key="scope" class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
        <div class="text-xs font-semibold uppercase text-indigo-300">{{ scope }}</div>
        <div v-for="t in list" :key="t.name" class="text-xs text-slate-200 flex items-center justify-between">
          <span>{{ t.name }}</span>
          <span v-if="t.destructive" class="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 text-[10px]">destructive</span>
        </div>
      </div>
    </div>

    <div class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
      <div class="text-sm font-semibold text-white">Recent MCP Invocations</div>
      <div v-if="!activity.length" class="text-xs text-slate-400">No MCP tool invocations recorded yet.</div>
      <div v-for="a in activity" :key="a.id" class="p-2 rounded bg-slate-950 border border-slate-800 text-xs flex items-center justify-between">
        <div>
          <span class="font-medium text-white">{{ a.tool_name }}</span>
          <span class="text-slate-400 ml-2">by {{ a.username }} ({{ a.scope }})</span>
        </div>
        <span class="px-2 py-0.5 rounded bg-slate-800 text-slate-200">{{ a.decision }}</span>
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
