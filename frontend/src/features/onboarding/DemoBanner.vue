<template>
  <div v-if="demoMode" class="mb-3 px-4 py-2 rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-200 text-xs flex items-center justify-between">
    <span><strong>Demo Mode:</strong> Read-only sandbox environment. Mutating actions are disabled.</span>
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
