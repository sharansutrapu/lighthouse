<template>
  <div v-if="stackId" class="lh-card">
    <strong style="font-size: 0.85rem; color: var(--text-main);">Catalog &amp; Stack Actions</strong>
    <div class="lh-actions">
      <button type="button" class="lh-btn" :aria-pressed="mode === 'clone'" @click="openMode('clone')">Clone Stack</button>
      <button type="button" class="lh-btn" :aria-pressed="mode === 'template'" @click="openMode('template')">Save as Template</button>
      <button type="button" class="lh-btn" :aria-pressed="mode === 'move'" @click="openMode('move')">Read-Only Move Plan</button>
    </div>

    <form v-if="mode" class="lh-actions" style="align-items: flex-end;" novalidate @submit.prevent="submit">
      <template v-if="mode === 'clone'">
        <label class="field">
          <span class="lh-subtitle">New stack name</span>
          <input v-model="newName" class="lh-input" autocomplete="off" spellcheck="false" :disabled="busy" />
        </label>
      </template>
      <template v-else-if="mode === 'template'">
        <label class="field">
          <span class="lh-subtitle">Template name</span>
          <input v-model="templateName" class="lh-input" autocomplete="off" :disabled="busy" />
        </label>
        <label class="field">
          <span class="lh-subtitle">Slug (optional)</span>
          <input v-model="templateSlug" class="lh-input" autocomplete="off" spellcheck="false" placeholder="my-stack-tpl" :disabled="busy" />
        </label>
      </template>
      <template v-else>
        <label class="field">
          <span class="lh-subtitle">Target host</span>
          <input v-model="targetHost" class="lh-input" autocomplete="off" spellcheck="false" placeholder="host or node name" :disabled="busy" />
        </label>
      </template>
      <button type="submit" class="lh-btn lh-btn-primary" :disabled="busy">{{ busy ? 'Working…' : submitLabel }}</button>
    </form>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">{{ error }}</div>
    <div v-if="status" class="lh-alert lh-alert-ok" role="status">{{ status }}</div>
    <div v-if="moveSteps.length" class="lh-code">
      <div v-for="s in moveSteps" :key="s">{{ s }}</div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, watch, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { showToast } from '../../utils/sharedState'
import { validateStackName } from './catalogHelpers'

const props = defineProps({ stack: { type: Object, default: null } })

const stackId = computed(() => props.stack?.id ?? null)
const stackName = computed(() => props.stack?.name || 'stack')

const mode = ref('')
const newName = ref('')
const templateName = ref('')
const templateSlug = ref('')
const targetHost = ref('')
const busy = ref(false)
const status = ref('')
const error = ref('')
const moveSteps = ref([])
let alive = true

const submitLabel = computed(() => ({ clone: 'Clone', template: 'Save template', move: 'Show plan' })[mode.value] || '')

function reset() {
  mode.value = ''
  status.value = ''
  error.value = ''
  moveSteps.value = []
}

watch(stackId, reset)
onUnmounted(() => { alive = false })

function openMode(next) {
  if (busy.value) return
  mode.value = mode.value === next ? '' : next
  status.value = ''
  error.value = ''
  moveSteps.value = []
  newName.value = `${stackName.value}-copy`.toLowerCase()
  templateName.value = stackName.value
  templateSlug.value = ''
}

async function submit() {
  if (busy.value) return
  status.value = ''
  error.value = ''
  const id = stackId.value
  const base = `/api/stacks/${encodeURIComponent(id)}`
  let res
  busy.value = true
  if (mode.value === 'clone') {
    const problem = validateStackName(newName.value)
    if (problem) {
      busy.value = false
      error.value = problem
      return
    }
    res = await api(`${base}/clone`, { method: 'POST', body: { new_name: newName.value.trim() } })
  } else if (mode.value === 'template') {
    res = await api(`${base}/save-as-template`, {
      method: 'POST',
      body: { name: templateName.value.trim(), slug: templateSlug.value.trim() },
    })
  } else {
    res = await api(`${base}/move-plan`, { method: 'POST', body: { target_host: targetHost.value.trim() } })
  }
  busy.value = false
  if (!alive || id !== stackId.value) return
  if (!res.ok) {
    error.value = res.error || 'The request failed.'
    return
  }
  if (mode.value === 'clone') {
    status.value = `Cloned to "${res.data?.name || newName.value.trim()}".`
    showToast('Stack cloned', status.value, 'success')
  } else if (mode.value === 'template') {
    status.value = `Saved template "${res.data?.slug}". Find it in the App Catalog.`
    showToast('Template saved', status.value, 'success')
  } else {
    moveSteps.value = res.data?.steps || []
  }
}
</script>

<style scoped>
.field { display: flex; flex-direction: column; gap: 0.25rem; }
</style>
