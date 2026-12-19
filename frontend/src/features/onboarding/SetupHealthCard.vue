<template>
  <div v-if="visible" class="lh-card" style="margin-bottom: 1rem; border-color: var(--border-active); flex-direction: row; flex-wrap: wrap; align-items: center; justify-content: space-between;">
    <div>
      <strong style="color: var(--text-main); font-size: 0.92rem;">Setup Progress: {{ completed }} / {{ total }} steps complete</strong>
      <div class="lh-subtitle">Finish initial hardening, backup, and alert configuration.</div>
    </div>
    <div class="lh-actions">
      <router-link to="/setup" class="lh-btn lh-btn-primary">Open Setup Wizard</router-link>
      <router-link to="/doctor" class="lh-btn">Run Doctor</router-link>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'

const completed = ref(0)
const total = ref(0)
const dismissed = ref(true)
const visible = computed(() => !dismissed.value && total.value > 0 && completed.value < total.value)
const controller = new AbortController()

onMounted(async () => {
  const res = await api('/api/setup/status', { signal: controller.signal })
  if (res.ok) {
    completed.value = res.data?.completed || 0
    total.value = res.data?.total || 0
    dismissed.value = !!res.data?.dismissed
  }
})
onUnmounted(() => controller.abort())
</script>
