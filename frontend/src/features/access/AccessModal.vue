<template>
  <Teleport to="body">
    <div class="acc-modal-backdrop" @mousedown.self="emit('close')">
      <div
        ref="dialog"
        class="acc-modal"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        tabindex="-1"
        @keydown="onKeydown"
      >
        <h2 :id="titleId">{{ title }}</h2>
        <slot />
      </div>
    </div>
  </Teleport>
</template>

<script setup>
// A small accessible dialog: Escape closes it, Tab stays inside it, focus moves
// in when it opens and back to the control that opened it when it closes.
import { ref, onMounted, onBeforeUnmount, nextTick } from 'vue';
import './access.css';

defineProps({ title: { type: String, required: true } });
const emit = defineEmits(['close']);

const dialog = ref(null);
const titleId = `acc-modal-title-${Math.random().toString(36).slice(2, 9)}`;
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
let opener = null;

const focusables = () => [...(dialog.value?.querySelectorAll(FOCUSABLE) ?? [])];

const onKeydown = (event) => {
  if (event.key === 'Escape') {
    event.stopPropagation();
    emit('close');
    return;
  }
  if (event.key !== 'Tab') return;
  const items = focusables();
  if (!items.length) {
    event.preventDefault();
    return;
  }
  const first = items[0];
  const last = items[items.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
};

onMounted(async () => {
  opener = document.activeElement;
  await nextTick();
  (focusables()[0] ?? dialog.value)?.focus();
});

onBeforeUnmount(() => {
  if (opener && typeof opener.focus === 'function') opener.focus();
});
</script>
