<template>
  <AutoModal :title="title" narrow @close="emit('cancel')">
    <slot />
    <template #footer>
      <button type="button" class="au-btn" :disabled="busy" @click="emit('cancel')">Cancel</button>
      <button type="button" class="au-btn" :class="danger ? 'au-btn-danger' : 'au-btn-primary'" :disabled="busy" @click="emit('confirm')">
        {{ busy ? 'Working…' : confirmLabel }}
      </button>
    </template>
  </AutoModal>
</template>

<script setup>
import AutoModal from './AutoModal.vue';

defineProps({
  title: { type: String, required: true },
  confirmLabel: { type: String, default: 'Confirm' },
  danger: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(['confirm', 'cancel']);
</script>
