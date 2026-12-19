<template>
  <div class="lh-page">
    <div>
      <h1 class="lh-title">Scoped MSP Mode</h1>
      <p class="lh-subtitle" style="color: var(--warning);">Organizational grouping and reporting only within this LightHouse instance.</p>
    </div>

    <form class="lh-card" novalidate @submit.prevent="createTenant">
      <div class="lh-grid-3">
        <input v-model="slug" placeholder="tenant-slug" aria-label="Tenant slug" class="lh-input" autocomplete="off" spellcheck="false" :disabled="creating" />
        <input v-model="name" placeholder="Tenant Name" aria-label="Tenant name" class="lh-input" maxlength="128" :disabled="creating" />
        <button type="submit" class="lh-btn lh-btn-primary" :disabled="creating">{{ creating ? 'Creating…' : 'Create Tenant' }}</button>
      </div>
      <div v-if="formError" class="lh-alert lh-alert-err" role="alert">{{ formError }}</div>
    </form>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">
      {{ error }}
      <button type="button" class="lh-btn" style="margin-left: 0.75rem;" :disabled="loading" @click="load">Retry</button>
    </div>

    <div class="lh-card">
      <div v-if="loading && !tenants.length" class="lh-subtitle" role="status">Loading tenants…</div>
      <div v-else-if="!tenants.length && !error" class="lh-subtitle">No tenants yet.</div>
      <template v-for="t in tenants" :key="t.id">
        <div class="lh-row">
          <div style="min-width: 0;">
            <strong style="color: var(--text-main);">{{ t.name }}</strong>
            <div class="lh-subtitle">{{ t.slug }}</div>
          </div>
          <div class="lh-actions">
            <button type="button" class="lh-btn" :aria-expanded="openId === t.id" :disabled="reportLoading === t.id" @click="toggleReport(t)">
              {{ reportLoading === t.id ? 'Loading…' : openId === t.id ? 'Hide report' : 'View report' }}
            </button>
            <button type="button" class="lh-btn lh-btn-danger" :disabled="deletingId === t.id" @click="removeTenant(t)">{{ deletingId === t.id ? 'Deleting…' : 'Delete' }}</button>
          </div>
        </div>
        <div v-if="openId === t.id && reports[t.id]" class="lh-grid-2">
          <div v-for="s in reports[t.id].sections" :key="s.id" class="lh-card">
            <strong style="color: var(--text-main); font-size: 0.9rem;">{{ s.title }}</strong>
            <div class="lh-subtitle">{{ s.summary }}</div>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { showToast } from '../../utils/sharedState'
import { confirmDialog } from '../../components/ui/useConfirm.js'
import { validateTenant } from './reportsHelpers'

const tenants = ref([])
const slug = ref('')
const name = ref('')
const loading = ref(true)
const error = ref('')
const formError = ref('')
const creating = ref(false)
const deletingId = ref(0)
const openId = ref(0)
const reportLoading = ref(0)
const reports = reactive({})
let controller = null

async function load() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const res = await api('/api/msp/tenants', { signal: mine.signal })
  if (mine !== controller) return
  loading.value = false
  if (res.ok) tenants.value = res.data?.tenants || []
  else error.value = res.error || 'Tenants could not be loaded.'
}

async function createTenant() {
  if (creating.value) return
  formError.value = validateTenant({ slug: slug.value, name: name.value })
  if (formError.value) return
  creating.value = true
  const res = await api('/api/msp/tenants', { method: 'POST', body: { slug: slug.value.trim().toLowerCase(), name: name.value.trim() } })
  creating.value = false
  if (!res.ok) {
    formError.value = res.error || 'The tenant could not be created.'
    return
  }
  slug.value = ''
  name.value = ''
  showToast('Tenant created', `"${res.data?.name || 'Tenant'}" was added.`, 'success')
  await load()
}

async function removeTenant(t) {
  if (deletingId.value) return
  const ok = await confirmDialog({
    title: 'Delete tenant?',
    message: `Delete "${t.name}" and its node and member assignments? Nodes and users themselves are not removed.`,
    confirmText: 'Delete',
    variant: 'danger',
  })
  if (!ok) return
  deletingId.value = t.id
  const res = await api(`/api/msp/tenants/${encodeURIComponent(t.id)}`, { method: 'DELETE' })
  deletingId.value = 0
  if (res.ok) {
    if (openId.value === t.id) openId.value = 0
    delete reports[t.id]
    await load()
  } else {
    showToast('Delete failed', res.error || 'The tenant could not be deleted.', 'error')
  }
}

async function toggleReport(t) {
  if (openId.value === t.id) {
    openId.value = 0
    return
  }
  reportLoading.value = t.id
  const res = await api(`/api/msp/tenants/${encodeURIComponent(t.id)}/report?window=7d`)
  reportLoading.value = 0
  if (res.ok && res.data?.report) {
    reports[t.id] = res.data.report
    openId.value = t.id
  } else {
    showToast('Report failed', res.error || 'The tenant report could not be built.', 'error')
  }
}

onMounted(load)
onUnmounted(() => controller?.abort())
</script>
