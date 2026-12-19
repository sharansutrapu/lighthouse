<template>
  <Teleport to="body">
    <div class="acc-modal-backdrop" @mousedown.self="requestClose">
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
import { ref, onMounted, onUpdated, onBeforeUnmount, nextTick } from 'vue';
import './access.css';

const props = defineProps({
  title: { type: String, required: true },
  // While a request is running, Escape and a click outside must not close the dialog.
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(['close']);

const requestClose = () => {
  if (!props.busy) emit('close');
};

const dialog = ref(null);
const titleId = `acc-modal-title-${Math.random().toString(36).slice(2, 9)}`;
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
let opener = null;

const focusables = () => [...(dialog.value?.querySelectorAll(FOCUSABLE) ?? [])];

const onKeydown = (event) => {
  if (event.key === 'Escape') {
    event.stopPropagation();
    requestClose();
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

// A button that turns disabled while it is saving drops the focus to the page
// behind; pull it back so Escape and Tab keep working inside the dialog.
onUpdated(() => {
  const active = document.activeElement;
  if (!active || active === document.body || active.disabled) dialog.value?.focus();
});

onBeforeUnmount(() => {
  if (opener && typeof opener.focus === 'function') opener.focus();
});
</script>
