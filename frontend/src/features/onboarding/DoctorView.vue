<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">System Doctor &amp; Diagnostics</h1>
        <p class="lh-subtitle">
          Runtime, security, storage, backup, and proxy self-checks.
          <span v-if="checkedAt">Last run {{ timeAgo(checkedAt) }}.</span>
        </p>
      </div>
      <div class="lh-actions">
        <button type="button" @click="loadDoctor" :disabled="loading" class="lh-btn">
          {{ loading ? 'Running...' : 'Re-run Checks' }}
        </button>
        <button type="button" @click="createSnapshot" :disabled="snapLoading" class="lh-btn lh-btn-warn">
          {{ snapLoading ? 'Snapshotting...' : 'Pre-Upgrade Snapshot' }}
        </button>
        <button type="button" @click="downloadBundle" :disabled="bundleLoading" class="lh-btn lh-btn-primary">
          {{ bundleLoading ? 'Preparing...' : 'Download Support Bundle' }}
        </button>
      </div>
    </div>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">{{ error }}</div>
    <div v-if="snapMsg" class="lh-alert lh-alert-ok" role="status">{{ snapMsg }}</div>

    <div class="lh-grid-4">
      <div class="lh-card">
        <div class="lh-subtitle">Passing</div>
        <div style="font-size: 1.35rem; font-weight: 700; color: var(--success);">{{ summary.pass }}</div>
      </div>
      <div class="lh-card">
        <div class="lh-subtitle">Warnings</div>
        <div style="font-size: 1.35rem; font-weight: 700; color: var(--warning);">{{ summary.warn }}</div>
      </div>
      <div class="lh-card">
        <div class="lh-subtitle">Failures</div>
        <div style="font-size: 1.35rem; font-weight: 700; color: var(--error);">{{ summary.fail }}</div>
      </div>
      <div class="lh-card">
        <div class="lh-subtitle">Total Checks</div>
        <div style="font-size: 1.35rem; font-weight: 700; color: var(--text-main);">{{ summary.total }}</div>
      </div>
    </div>

    <div class="lh-card">
      <div v-if="loading && !checks.length" class="lh-subtitle" role="status">Running checks…</div>
      <div v-else-if="!checks.length && !error" class="lh-subtitle">No checks were returned.</div>
      <div v-for="c in sortedChecks" :key="c.id" class="lh-row" style="align-items: flex-start;">
        <div style="display: flex; flex-direction: column; gap: 0.25rem; min-width: 0;">
          <div class="lh-actions">
            <span class="lh-badge" :class="`lh-badge-${doctorStatusTone(c.status)}`">{{ c.status }}</span>
            <span class="lh-badge">{{ c.category }}</span>
            <strong style="color: var(--text-main); font-size: 0.9rem;">{{ c.title }}</strong>
          </div>
          <div style="font-size: 0.85rem; color: var(--text-dim); overflow-wrap: anywhere;">{{ c.detail }}</div>
          <div v-if="c.fix_hint" style="font-size: 0.78rem; color: var(--warning); overflow-wrap: anywhere;">Fix: {{ c.fix_hint }}</div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { timeAgo } from '../_shared/format.js'
import { downloadFromApi } from '../supply/download.js'
import { formatBytes, showToast } from '../../utils/sharedState'
import { summarizeDoctorChecks, doctorStatusTone, sortDoctorChecks } from './onboardingHelpers'

const checks = ref([])
const checkedAt = ref('')
const loading = ref(false)
const snapLoading = ref(false)
const bundleLoading = ref(false)
const error = ref('')
const snapMsg = ref('')
const summary = computed(() => summarizeDoctorChecks(checks.value))
const sortedChecks = computed(() => sortDoctorChecks(checks.value))
let controller = null

async function loadDoctor() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const res = await api('/api/admin/doctor', { signal: mine.signal })
  if (mine !== controller) return
  if (res.ok) {
    checks.value = res.data?.checks || []
    checkedAt.value = res.data?.checked_at || ''
  } else {
    error.value = res.error || 'Failed to run doctor checks'
  }
  loading.value = false
}

async function createSnapshot() {
  if (snapLoading.value) return
  snapLoading.value = true
  snapMsg.value = ''
  error.value = ''
  const res = await api('/api/admin/upgrade/snapshot', { method: 'POST' })
  if (res.ok) {
    snapMsg.value = `Created snapshot ${res.data?.filename || ''} (${formatBytes(res.data?.size_bytes)})`
    showToast('Snapshot created', snapMsg.value, 'success')
  } else {
    error.value = res.error || 'Snapshot failed'
  }
  snapLoading.value = false
}

async function downloadBundle() {
  if (bundleLoading.value) return
  bundleLoading.value = true
  error.value = ''
  try {
    await downloadFromApi('/api/admin/support-bundle', 'lighthouse-support-bundle.zip')
  } catch (e) {
    error.value = e?.message || 'The support bundle could not be downloaded.'
  } finally {
    bundleLoading.value = false
  }
}

onMounted(loadDoctor)
onUnmounted(() => controller?.abort())
</script>
