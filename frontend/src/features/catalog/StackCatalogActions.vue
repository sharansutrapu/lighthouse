<template>
  <div v-if="stackId" class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-2">
    <div class="text-xs font-semibold text-slate-300">Catalog & Stack Actions</div>
    <div class="flex flex-wrap gap-2">
      <button @click="cloneStack" class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">Clone Stack</button>
      <button @click="saveTemplate" class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">Save as Template</button>
      <button @click="loadMovePlan" class="px-2.5 py-1 rounded bg-indigo-600/20 hover:bg-indigo-600/30 text-xs text-indigo-300">Read-Only Move Plan</button>
    </div>
    <div v-if="status" class="text-xs text-emerald-300">{{ status }}</div>
    <div v-if="moveSteps.length" class="text-xs text-slate-300 bg-slate-950 p-2 rounded border border-slate-800">
      <div v-for="s in moveSteps" :key="s">{{ s }}</div>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { api } from '../_shared/api.js'

const props = defineProps({ stackId: [Number, String], stackName: String })
const status = ref('')
const moveSteps = ref([])

async function cloneStack() {
  const newName = window.prompt('New stack name:', `${props.stackName || 'stack'}-copy`)
  if (!newName) return
  const res = await api(`/api/stacks/${props.stackId}/clone`, { method: 'POST', body: { new_name: newName } })
  status.value = res.ok ? `Cloned to ${newName}` : (res.error || 'Clone failed')
}

async function saveTemplate() {
  const res = await api(`/api/stacks/${props.stackId}/save-as-template`, { method: 'POST', body: {} })
  status.value = res.ok ? `Saved template "${res.data?.slug}"` : (res.error || 'Save failed')
}

async function loadMovePlan() {
  const res = await api(`/api/stacks/${props.stackId}/move-plan`, { method: 'POST', body: { target_host: 'remote-host' } })
  if (res.ok) moveSteps.value = res.data?.steps || []
}
</script>
