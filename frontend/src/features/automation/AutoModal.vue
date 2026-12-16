<template>
  <Teleport to="body">
    <div class="modal-overlay au-overlay" @mousedown.self="emit('close')">
      <div
        ref="panel"
        class="au-modal"
        :class="{ narrow }"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        tabindex="-1"
        @keydown="onKeydown"
      >
        <header class="au-modal-head">
          <h2 :id="titleId">{{ title }}</h2>
          <button type="button" class="au-btn au-btn-sm" aria-label="Close" @click="emit('close')">Close</button>
        </header>
        <div class="au-modal-body">
          <slot />
        </div>
        <footer class="au-modal-foot">
          <slot name="footer" />
        </footer>
      </div>
    </div>
  </Teleport>
</template>

<script setup>
// A dialog that keeps keyboard focus inside while it is open, closes on Escape
// and hands focus back to whatever opened it.
import { onMounted, onBeforeUnmount, ref } from 'vue';

defineProps({
  title: { type: String, required: true },
  narrow: { type: Boolean, default: false },
});
const emit = defineEmits(['close']);

const panel = ref(null);
const titleId = `au-modal-${Math.random().toString(36).slice(2, 9)}`;
let opener = null;

const FOCUSABLE = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';

function onKeydown(event) {
  if (event.key === 'Escape') {
    event.stopPropagation();
    emit('close');
    return;
  }
  if (event.key !== 'Tab' || !panel.value) return;
  const items = [...panel.value.querySelectorAll(FOCUSABLE)].filter((el) => el.offsetParent !== null);
  if (items.length === 0) {
    event.preventDefault();
    return;
  }
  const first = items[0];
  const last = items[items.length - 1];
  if (event.shiftKey && (document.activeElement === first || document.activeElement === panel.value)) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

onMounted(() => {
  opener = document.activeElement;
  panel.value?.focus();
});

onBeforeUnmount(() => {
  if (opener && typeof opener.focus === 'function') opener.focus();
});
</script>
