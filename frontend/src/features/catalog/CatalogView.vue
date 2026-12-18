<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">App Catalog</h1>
        <p class="lh-subtitle">One-click Compose templates with plan preview and generated secrets.</p>
      </div>
      <div class="lh-actions">
        <input v-model="query" placeholder="Search templates..." class="lh-input" />
        <select v-model="category" class="lh-input">
          <option value="">All Categories</option>
          <option v-for="c in categories" :key="c" :value="c">{{ c }}</option>
        </select>
      </div>
    </div>

    <div class="lh-grid-3">
      <div v-for="t in filtered" :key="t.slug" class="lh-card" style="justify-content: space-between;">
        <div>
          <div class="lh-header">
            <strong style="color: var(--text-main);">{{ t.name }}</strong>
            <span class="lh-badge lh-badge-info">{{ t.category }}</span>
          </div>
          <p class="lh-subtitle">{{ t.description }}</p>
        </div>
        <button @click="selectTemplate(t)" class="lh-btn lh-btn-primary">
          Configure &amp; Deploy
        </button>
      </div>
    </div>

    <div v-if="selected" class="lh-modal-backdrop">
      <div class="lh-modal">
        <div class="lh-header">
          <h2 class="lh-title" style="font-size: 1.15rem;">Deploy {{ selected.name }}</h2>
          <button @click="selected = null" class="lh-btn">Close</button>
        </div>

        <div style="display: flex; flex-direction: column; gap: 0.75rem;">
          <div style="display: flex; flex-direction: column; gap: 0.25rem;">
            <label class="lh-subtitle">Stack Name</label>
            <input v-model="stackName" class="lh-input" />
          </div>
          <div v-for="p in selectedParams" :key="p.name" style="display: flex; flex-direction: column; gap: 0.25rem;">
            <label class="lh-subtitle">{{ p.label || p.name }}</label>
            <input v-model="paramValues[p.name]" :placeholder="p.default || ''" class="lh-input" />
          </div>
        </div>

        <div v-if="planCompose" style="display: flex; flex-direction: column; gap: 0.35rem;">
          <div class="lh-subtitle">Rendered Compose Preview</div>
          <pre class="lh-code">{{ planCompose }}</pre>
        </div>

        <div v-if="msg" class="lh-alert lh-alert-ok">{{ msg }}</div>
        <div v-if="err" class="lh-alert lh-alert-err">{{ err }}</div>

        <div class="lh-actions" style="justify-content: flex-end;">
          <button @click="previewPlan" class="lh-btn">Preview Plan</button>
          <button @click="deploy" class="lh-btn lh-btn-primary">Create Stack</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../_shared/api.js'
import { filterCatalogTemplates, extractCatalogCategories, parseParamsJSON } from './catalogHelpers'

const templates = ref([])
const query = ref('')
const category = ref('')
const selected = ref(null)
const stackName = ref('')
const paramValues = ref({})
const planCompose = ref('')
const msg = ref('')
const err = ref('')

const categories = computed(() => extractCatalogCategories(templates.value))
const filtered = computed(() => filterCatalogTemplates(templates.value, { category: category.value, query: query.value }))
const selectedParams = computed(() => parseParamsJSON(selected.value?.params_json))

function selectTemplate(t) {
  selected.value = t
  stackName.value = t.slug
  planCompose.value = ''
  msg.value = ''
  err.value = ''
  const vals = {}
  for (const p of parseParamsJSON(t.params_json)) {
    vals[p.name] = p.default || ''
  }
  paramValues.value = vals
}

async function previewPlan() {
  err.value = ''
  const res = await api(`/api/catalog/${selected.value.slug}/plan`, { method: 'POST', body: { stack_name: stackName.value, params: paramValues.value } })
  if (res.ok) {
    planCompose.value = res.data?.compose_content || ''
  } else {
    err.value = res.error || 'Plan failed'
  }
}

async function deploy() {
  err.value = ''
  msg.value = ''
  const res = await api(`/api/catalog/${selected.value.slug}/deploy`, { method: 'POST', body: { stack_name: stackName.value, params: paramValues.value } })
  if (res.ok) {
    msg.value = `Created stack "${res.data?.name}"`
  } else {
    err.value = res.error || 'Deploy failed'
  }
}

onMounted(async () => {
  const res = await api('/api/catalog')
  if (res.ok) templates.value = res.data?.templates || []
})
</script>
