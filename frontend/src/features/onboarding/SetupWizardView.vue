<template>
  <div class="p-6 max-w-4xl mx-auto space-y-6">
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-bold text-white">Setup Checklist</h1>
        <p class="text-sm text-slate-400">Complete these steps to harden and configure LightHouse.</p>
      </div>
      <button v-if="!dismissed" @click="toggleDismiss(true)" class="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-sm">
        Dismiss Wizard
      </button>
      <button v-else @click="toggleDismiss(false)" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-sm">
        Re-open Wizard
      </button>
    </div>

    <div class="w-full bg-slate-800 rounded-full h-2.5">
      <div class="bg-indigo-500 h-2.5 rounded-full transition-all" :style="{ width: progress.percent + '%' }"></div>
    </div>
    <div class="text-xs text-slate-400">{{ progress.completed }} of {{ progress.total }} completed ({{ progress.percent }}%)</div>

    <div class="space-y-2">
      <div v-for="s in steps" :key="s.id" class="p-4 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between">
        <div>
          <div class="flex items-center gap-2">
            <span class="text-sm font-semibold" :class="s.done ? 'text-emerald-400' : 'text-slate-200'">
              {{ s.done ? '✓' : '○' }} {{ s.title }}
            </span>
            <span v-if="s.required" class="text-[10px] uppercase px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300">Required</span>
          </div>
          <div class="text-xs text-slate-400 mt-0.5">{{ s.detail }}</div>
        </div>
        <router-link v-if="s.route && !s.done" :to="s.route" class="px-3 py-1 rounded bg-indigo-600/20 text-indigo-300 hover:bg-indigo-600/30 text-xs">
          Configure →
        </router-link>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../_shared/api.js'
import { computeWizardProgress } from './onboardingHelpers'

const steps = ref([])
const dismissed = ref(false)
const progress = computed(() => computeWizardProgress(steps.value))

async function load() {
  const res = await api('/api/setup/status')
  if (res.ok) {
    steps.value = res.data?.steps || []
    dismissed.value = !!res.data?.dismissed
  }
}

async function toggleDismiss(val) {
  await api(val ? '/api/setup/dismiss' : '/api/setup/reopen', { method: 'POST' })
  dismissed.value = val
}

onMounted(load)
</script>
