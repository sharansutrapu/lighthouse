<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">Setup Checklist</h1>
        <p class="lh-subtitle">Complete these steps to harden and configure LightHouse.</p>
      </div>
      <button v-if="!dismissed" @click="toggleDismiss(true)" class="lh-btn">Dismiss Wizard</button>
      <button v-else @click="toggleDismiss(false)" class="lh-btn lh-btn-primary">Re-open Wizard</button>
    </div>

    <div class="lh-card">
      <div class="lh-progress">
        <div class="lh-progress-bar" :style="{ width: progress.percent + '%' }"></div>
      </div>
      <div class="lh-subtitle">{{ progress.completed }} of {{ progress.total }} completed ({{ progress.percent }}%)</div>
    </div>

    <div class="lh-card">
      <div v-for="s in steps" :key="s.id" class="lh-row">
        <div>
          <div class="lh-actions">
            <strong :style="{ color: s.done ? 'var(--success)' : 'var(--text-main)', fontSize: '0.9rem' }">
              {{ s.done ? '✓' : '○' }} {{ s.title }}
            </strong>
            <span v-if="s.required" class="lh-badge lh-badge-warn">Required</span>
          </div>
          <div class="lh-subtitle">{{ s.detail }}</div>
        </div>
        <router-link v-if="s.route && !s.done" :to="s.route" class="lh-btn lh-btn-primary">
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
