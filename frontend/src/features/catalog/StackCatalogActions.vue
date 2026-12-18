<template>
  <div v-if="stackId" class="lh-card">
    <strong style="font-size: 0.85rem; color: var(--text-main);">Catalog &amp; Stack Actions</strong>
    <div class="lh-actions">
      <button @click="cloneStack" class="lh-btn">Clone Stack</button>
      <button @click="saveTemplate" class="lh-btn">Save as Template</button>
      <button @click="loadMovePlan" class="lh-btn lh-btn-primary">Read-Only Move Plan</button>
    </div>
    <div v-if="status" class="lh-alert lh-alert-ok">{{ status }}</div>
    <div v-if="moveSteps.length" class="lh-code">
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
