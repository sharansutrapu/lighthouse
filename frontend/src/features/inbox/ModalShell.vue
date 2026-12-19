<template>
  <Teleport to="body">
    <div class="inbox-modal-overlay" @mousedown.self="onOverlay">
      <div
        ref="panel"
        class="inbox-modal"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        tabindex="-1"
        @keydown="onKeydown"
      >
        <h2 :id="titleId">{{ title }}</h2>
        <slot />
        <div class="inbox-modal-actions">
          <slot name="actions" />
        </div>
      </div>
    </div>
  </Teleport>
</template>

<script>
let nextModalId = 0;
</script>

<script setup>
// The frame of the inbox's dialogs: a labelled, modal dialog that moves focus
// into itself, keeps Tab inside, closes on Escape or a click outside (unless
// something is in progress) and hands focus back to what opened it.
import { ref, onMounted, onUpdated, onBeforeUnmount, nextTick } from 'vue';
import './inbox.css';

const props = defineProps({
  title: { type: String, required: true },
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(['close']);

const panel = ref(null);
const titleId = `inbox-modal-title-${++nextModalId}`;
let opener = null;

const FOCUSABLE = 'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

const focusables = () => (panel.value ? Array.from(panel.value.querySelectorAll(FOCUSABLE)) : []);

onMounted(async () => {
  opener = document.activeElement;
  await nextTick();
  const preferred = panel.value?.querySelector('[data-autofocus]');
  (preferred || focusables()[0] || panel.value)?.focus();
});

// A button that disappears or turns disabled (a request started) drops the
// focus to the page behind; pull it back so Escape and Tab keep working.
onUpdated(() => {
  const active = document.activeElement;
  if (!active || active === document.body || active.disabled || !panel.value?.contains(active)) panel.value?.focus();
});

onBeforeUnmount(() => {
  if (opener && typeof opener.focus === 'function' && document.contains(opener)) opener.focus();
});

const onOverlay = () => {
  if (!props.busy) emit('close');
};

const onKeydown = (event) => {
  if (event.key === 'Escape') {
    event.stopPropagation();
    if (!props.busy) emit('close');
    return;
  }
  if (event.key !== 'Tab') return;
  const items = focusables();
  if (items.length === 0) {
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
</script>
