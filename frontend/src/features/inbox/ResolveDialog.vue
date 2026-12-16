<template>
  <ModalShell title="Resolve this item" @close="$emit('close')">
    <p class="inbox-why">
      <strong>{{ item.title }}</strong>
    </p>
    <p class="inbox-params">
      Resolving closes the item. If the problem is still there it will come back by itself; to keep it quiet while you work
      on it, acknowledge or snooze it instead.
    </p>
    <label class="inbox-meta" :for="noteId">Note (optional, visible to everyone who can see this item)</label>
    <textarea
      :id="noteId"
      v-model="note"
      class="inbox-textarea"
      maxlength="500"
      rows="3"
      data-autofocus
      placeholder="What was done?"
    ></textarea>
    <template #actions>
      <button type="button" class="inbox-btn" @click="$emit('close')">Cancel</button>
      <button type="button" class="inbox-btn inbox-btn--primary" @click="$emit('confirm', note.trim())">Resolve</button>
    </template>
  </ModalShell>
</template>

<script setup>
import { ref } from 'vue';
import ModalShell from './ModalShell.vue';

defineProps({ item: { type: Object, required: true } });
defineEmits(['close', 'confirm']);

const note = ref('');
const noteId = `inbox-resolve-note-${Math.random().toString(36).slice(2, 8)}`;
</script>
