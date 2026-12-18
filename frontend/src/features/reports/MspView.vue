<template>
  <div class="p-6 max-w-4xl mx-auto space-y-6">
    <div>
      <h1 class="text-2xl font-bold text-white">Scoped MSP Mode</h1>
      <p class="text-xs text-amber-300 mt-1">Organizational grouping and reporting only within this LightHouse instance.</p>
    </div>

    <div class="p-4 rounded-xl bg-slate-900 border border-slate-800 grid grid-cols-1 sm:grid-cols-3 gap-2">
      <input v-model="slug" placeholder="tenant-slug" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
      <input v-model="name" placeholder="Tenant Name" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
      <button @click="createTenant" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs">Create Tenant</button>
    </div>

    <div class="space-y-2">
      <div v-for="t in tenants" :key="t.id" class="p-4 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between">
        <div>
          <div class="font-semibold text-white">{{ t.name }}</div>
          <div class="text-xs text-slate-400">{{ t.slug }}</div>
        </div>
        <button @click="removeTenant(t.id)" class="text-xs text-red-400 hover:text-red-300">Delete</button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const tenants = ref([])
const slug = ref('')
const name = ref('')

async function load() {
  const res = await api('/api/msp/tenants')
  if (res.ok) tenants.value = res.data?.tenants || []
}

async function createTenant() {
  if (!slug.value || !name.value) return
  await api('/api/msp/tenants', { method: 'POST', body: { slug: slug.value, name: name.value } })
  slug.value = ''
  name.value = ''
  await load()
}

async function removeTenant(id) {
  await api(`/api/msp/tenants/${id}`, { method: 'DELETE' })
  await load()
}

onMounted(load)
</script>
