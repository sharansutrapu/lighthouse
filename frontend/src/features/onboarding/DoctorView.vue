<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">System Doctor &amp; Diagnostics</h1>
        <p class="lh-subtitle">Runtime, security, storage, backup, and proxy self-checks.</p>
      </div>
      <div class="lh-actions">
        <button @click="loadDoctor" :disabled="loading" class="lh-btn">
          {{ loading ? 'Running...' : 'Re-run Checks' }}
        </button>
        <button @click="createSnapshot" :disabled="snapLoading" class="lh-btn lh-btn-warn">
          {{ snapLoading ? 'Snapshotting...' : 'Pre-Upgrade Snapshot' }}
        </button>
        <a href="/api/admin/support-bundle" class="lh-btn lh-btn-primary">
          Download Support Bundle
        </a>
      </div>
    </div>

    <div v-if="error" class="lh-alert lh-alert-err">{{ error }}</div>
    <div v-if="snapMsg" class="lh-alert lh-alert-ok">{{ snapMsg }}</div>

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
      <div v-for="c in checks" :key="c.id" class="lh-row" style="align-items: flex-start;">
        <div style="display: flex; flex-direction: column; gap: 0.25rem;">
          <div class="lh-actions">
            <span class="lh-badge" :class="badgeClass(c.status)">{{ c.status }}</span>
            <span class="lh-badge">{{ c.category }}</span>
            <strong style="color: var(--text-main); font-size: 0.9rem;">{{ c.title }}</strong>
          </div>
          <div style="font-size: 0.85rem; color: var(--text-dim);">{{ c.detail }}</div>
          <div v-if="c.fix_hint" style="font-size: 0.78rem; color: var(--warning);">Fix: {{ c.fix_hint }}</div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const checks = ref([])
const summary = ref({ pass: 0, warn: 0, fail: 0, info: 0, total: 0 })
const loading = ref(false)
const snapLoading = ref(false)
const error = ref('')
const snapMsg = ref('')

function badgeClass(status) {
  if (status === 'pass') return 'lh-badge-ok'
  if (status === 'warn') return 'lh-badge-warn'
  if (status === 'fail') return 'lh-badge-danger'
  return 'lh-badge-info'
}

async function loadDoctor() {
  loading.value = true
  error.value = ''
  const res = await api('/api/admin/doctor')
  if (res.ok) {
    checks.value = res.data?.checks || []
    summary.value = res.data?.summary || summary.value
  } else {
    error.value = res.error || 'Failed to run doctor checks'
  }
  loading.value = false
}

async function createSnapshot() {
  snapLoading.value = true
  snapMsg.value = ''
  error.value = ''
  const res = await api('/api/admin/upgrade/snapshot', { method: 'POST' })
  if (res.ok) {
    snapMsg.value = `Created snapshot ${res.data.filename} (${res.data.size_bytes} bytes)`
  } else {
    error.value = res.error || 'Snapshot failed'
  }
  snapLoading.value = false
}

onMounted(loadDoctor)
</script>
