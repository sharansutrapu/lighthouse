<template>
  <div v-if="demoMode" class="lh-alert lh-alert-warn" style="margin-bottom: 0.75rem;">
    <strong>Demo Mode:</strong> Read-only sandbox environment. Mutating actions are disabled.
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const demoMode = ref(false)
onMounted(async () => {
  const res = await api('/api/config')
  if (res.ok) demoMode.value = !!res.data?.demo_mode
})
</script>
