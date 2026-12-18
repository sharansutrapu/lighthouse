<template>
  <div class="p-6 max-w-5xl mx-auto space-y-6">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-2xl font-bold text-white">System Doctor & Diagnostics</h1>
        <p class="text-sm text-slate-400">Runtime, security, storage, backup, and proxy self-checks.</p>
      </div>
      <div class="flex items-center gap-2">
        <button @click="loadDoctor" :disabled="loading" class="px-3 py-2 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm">
          {{ loading ? 'Running...' : 'Re-run Checks' }}
        </button>
        <button @click="createSnapshot" :disabled="snapLoading" class="px-3 py-2 rounded bg-amber-600/20 hover:bg-amber-600/30 text-amber-300 border border-amber-500/30 text-sm">
          {{ snapLoading ? 'Snapshotting...' : 'Pre-Upgrade Snapshot' }}
        </button>
        <a href="/api/admin/support-bundle" class="px-3 py-2 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-sm">
          Download Support Bundle
        </a>
      </div>
    </div>

    <div v-if="error" class="p-3 rounded bg-red-950/60 border border-red-500/40 text-red-200 text-sm">{{ error }}</div>
    <div v-if="snapMsg" class="p-3 rounded bg-emerald-950/60 border border-emerald-500/40 text-emerald-200 text-sm">{{ snapMsg }}</div>

    <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
      <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
        <div class="text-xs text-slate-400">Passing</div>
        <div class="text-xl font-semibold text-emerald-400">{{ summary.pass }}</div>
      </div>
      <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
        <div class="text-xs text-slate-400">Warnings</div>
        <div class="text-xl font-semibold text-amber-400">{{ summary.warn }}</div>
      </div>
      <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
        <div class="text-xs text-slate-400">Failures</div>
        <div class="text-xl font-semibold text-red-400">{{ summary.fail }}</div>
      </div>
      <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
        <div class="text-xs text-slate-400">Total Checks</div>
        <div class="text-xl font-semibold text-white">{{ summary.total }}</div>
      </div>
    </div>

    <div class="space-y-2">
      <div v-for="c in checks" :key="c.id" class="p-4 rounded-lg bg-slate-900 border border-slate-800 flex items-start justify-between gap-4">
        <div class="space-y-1">
          <div class="flex items-center gap-2">
            <span class="text-xs uppercase px-2 py-0.5 rounded font-semibold"
              :class="{
                'bg-emerald-500/20 text-emerald-300': c.status === 'pass',
                'bg-amber-500/20 text-amber-300': c.status === 'warn',
                'bg-red-500/20 text-red-300': c.status === 'fail',
                'bg-sky-500/20 text-sky-300': c.status === 'info',
              }">{{ c.status }}</span>
            <span class="text-xs text-slate-500 uppercase">{{ c.category }}</span>
            <span class="font-medium text-white">{{ c.title }}</span>
          </div>
          <div class="text-sm text-slate-300">{{ c.detail }}</div>
          <div v-if="c.fix_hint" class="text-xs text-amber-300/90">Fix: {{ c.fix_hint }}</div>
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
