<template>
  <div class="lh-page">
    <div>
      <h1 class="lh-title">Scoped MSP Mode</h1>
      <p class="lh-subtitle" style="color: var(--warning);">Organizational grouping and reporting only within this LightHouse instance.</p>
    </div>

    <div class="lh-card">
      <div class="lh-grid-3">
        <input v-model="slug" placeholder="tenant-slug" class="lh-input" />
        <input v-model="name" placeholder="Tenant Name" class="lh-input" />
        <button @click="createTenant" class="lh-btn lh-btn-primary">Create Tenant</button>
      </div>
    </div>

    <div class="lh-card">
      <div v-for="t in tenants" :key="t.id" class="lh-row">
        <div>
          <strong style="color: var(--text-main);">{{ t.name }}</strong>
          <div class="lh-subtitle">{{ t.slug }}</div>
        </div>
        <button @click="removeTenant(t.id)" class="lh-btn lh-btn-danger">Delete</button>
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
