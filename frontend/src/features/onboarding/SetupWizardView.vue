<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">Setup Checklist</h1>
        <p class="lh-subtitle">Complete these steps to harden and configure LightHouse.</p>
      </div>
      <template v-if="isAdmin && loaded">
        <button v-if="!dismissed" type="button" @click="toggleDismiss(true)" :disabled="saving" class="lh-btn">Dismiss Wizard</button>
        <button v-else type="button" @click="toggleDismiss(false)" :disabled="saving" class="lh-btn lh-btn-primary">Re-open Wizard</button>
      </template>
    </div>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">
      {{ error }}
      <button type="button" class="lh-btn" style="margin-left: 0.75rem;" :disabled="loading" @click="load">Retry</button>
    </div>
    <div v-else-if="loading && !loaded" class="lh-subtitle" role="status">Loading…</div>

    <template v-if="loaded">
      <div class="lh-card">
        <div
          class="lh-progress"
          role="progressbar"
          aria-label="Setup progress"
          aria-valuemin="0"
          aria-valuemax="100"
          :aria-valuenow="progress.percent"
        >
          <div class="lh-progress-bar" :style="{ width: progress.percent + '%' }"></div>
        </div>
        <div class="lh-subtitle">{{ progress.completed }} of {{ progress.total }} completed ({{ progress.percent }}%)</div>
      </div>

      <div class="lh-card">
        <div v-if="!steps.length" class="lh-subtitle">There are no setup steps.</div>
        <div v-for="s in steps" :key="s.id" class="lh-row">
          <div style="min-width: 0;">
            <div class="lh-actions">
              <strong :style="{ color: s.done ? 'var(--success)' : 'var(--text-main)', fontSize: '0.9rem' }">
                <span aria-hidden="true">{{ s.done ? '✓' : '○' }}</span> {{ s.title }}
                <span class="sr-only">{{ s.done ? '(done)' : '(not done)' }}</span>
              </strong>
              <span v-if="s.required" class="lh-badge lh-badge-warn">Required</span>
            </div>
            <div class="lh-subtitle">{{ s.detail }}</div>
          </div>
          <router-link v-if="stepRoute(s) && !s.done" :to="stepRoute(s)" class="lh-btn lh-btn-primary">
            Configure →
          </router-link>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { sharedState, showToast } from '../../utils/sharedState'
import { computeWizardProgress, setupStepRoute } from './onboardingHelpers'

const steps = ref([])
const dismissed = ref(false)
const loading = ref(false)
const loaded = ref(false)
const saving = ref(false)
const error = ref('')
const isAdmin = computed(() => !!sharedState.currentUser?.is_admin)
const progress = computed(() => computeWizardProgress(steps.value))
const stepRoute = setupStepRoute
let controller = null

async function load() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const res = await api('/api/setup/status', { signal: mine.signal })
  if (mine !== controller) return
  loading.value = false
  if (res.ok) {
    steps.value = res.data?.steps || []
    dismissed.value = !!res.data?.dismissed
    loaded.value = true
  } else {
    error.value = res.error || 'Could not load the setup status.'
  }
}

async function toggleDismiss(val) {
  if (saving.value) return
  saving.value = true
  const res = await api(val ? '/api/setup/dismiss' : '/api/setup/reopen', { method: 'POST' })
  saving.value = false
  if (res.ok) {
    dismissed.value = val
    showToast(val ? 'Wizard dismissed' : 'Wizard re-opened', val ? 'The dashboard reminder is hidden.' : 'The dashboard reminder is back.', 'success')
  } else {
    showToast('Update failed', res.error || 'Could not update the setup wizard.', 'error')
  }
}

onMounted(load)
onUnmounted(() => controller?.abort())
</script>
