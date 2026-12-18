<template>
  <div class="p-6 max-w-6xl mx-auto space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-2xl font-bold text-white">App Catalog</h1>
        <p class="text-sm text-slate-400">One-click Compose templates with plan preview and generated secrets.</p>
      </div>
      <div class="flex items-center gap-2">
        <input v-model="query" placeholder="Search templates..." class="px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-sm text-white" />
        <select v-model="category" class="px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-sm text-white">
          <option value="">All Categories</option>
          <option v-for="c in categories" :key="c" :value="c">{{ c }}</option>
        </select>
      </div>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
      <div v-for="t in filtered" :key="t.slug" class="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-col justify-between gap-3">
        <div>
          <div class="flex items-center justify-between">
            <span class="font-semibold text-white">{{ t.name }}</span>
            <span class="text-xs px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300">{{ t.category }}</span>
          </div>
          <p class="text-xs text-slate-400 mt-1.5">{{ t.description }}</p>
        </div>
        <button @click="selectTemplate(t)" class="w-full py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium">
          Configure & Deploy
        </button>
      </div>
    </div>

    <div v-if="selected" class="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
      <div class="bg-slate-900 border border-slate-700 rounded-xl max-w-2xl w-full p-5 space-y-4 max-h-[90vh] overflow-y-auto">
        <div class="flex items-center justify-between">
          <h2 class="text-lg font-bold text-white">Deploy {{ selected.name }}</h2>
          <button @click="selected = null" class="text-slate-400 hover:text-white text-sm">Close</button>
        </div>

        <div class="space-y-3">
          <div>
            <label class="text-xs text-slate-400">Stack Name</label>
            <input v-model="stackName" class="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
          </div>
          <div v-for="p in selectedParams" :key="p.name">
            <label class="text-xs text-slate-400">{{ p.label || p.name }}</label>
            <input v-model="paramValues[p.name]" :placeholder="p.default || ''" class="w-full mt-1 px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
          </div>
        </div>

        <div v-if="planCompose" class="space-y-1">
          <div class="text-xs text-slate-400">Rendered Compose Preview</div>
          <pre class="p-3 rounded bg-slate-950 border border-slate-800 text-xs text-emerald-300 overflow-x-auto">{{ planCompose }}</pre>
        </div>

        <div v-if="msg" class="text-xs text-emerald-300">{{ msg }}</div>
        <div v-if="err" class="text-xs text-red-300">{{ err }}</div>

        <div class="flex justify-end gap-2">
          <button @click="previewPlan" class="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs">Preview Plan</button>
          <button @click="deploy" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs">Create Stack</button>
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
