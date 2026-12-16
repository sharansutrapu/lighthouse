<template>
  <Teleport to="body">
    <div class="pst-backdrop" :class="{ 'pst-backdrop-drawer': drawer }" @mousedown.self="requestClose">
      <div
        ref="panel"
        class="pst-modal"
        :class="{ 'pst-drawer': drawer }"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        :aria-busy="busy ? 'true' : undefined"
        tabindex="-1"
        @keydown="onKeydown"
      >
        <header class="pst-modal-head">
          <h2 :id="titleId">{{ title }}</h2>
          <button type="button" class="pst-icon-btn" aria-label="Close" :disabled="busy" @click="requestClose">&times;</button>
        </header>
        <div class="pst-modal-body">
          <slot />
        </div>
        <footer v-if="$slots.footer" class="pst-modal-foot">
          <slot name="footer" />
        </footer>
      </div>
    </div>
  </Teleport>
</template>

<script>
let nextId = 0;
</script>

<script setup>
// A small accessible dialog (or right-hand drawer): labelled by its title,
// closes on Escape and on a click outside, keeps Tab inside, and gives the
// focus back to whatever opened it. While `busy` it refuses to close, so a
// request in flight cannot be orphaned.
import { onBeforeUnmount, onMounted, nextTick, ref } from 'vue';

const props = defineProps({
  title: { type: String, required: true },
  drawer: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(['close']);

const panel = ref(null);
const titleId = `pst-modal-title-${++nextId}`;
let opener = null;

const FOCUSABLE = 'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

const focusables = () => [...(panel.value?.querySelectorAll(FOCUSABLE) || [])].filter((el) => !el.hidden);

const requestClose = () => {
  if (!props.busy) emit('close');
};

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
    panel.value?.focus();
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
  const target = panel.value?.querySelector('[data-autofocus]:not([disabled])') || focusables()[0] || panel.value;
  target?.focus();
});

onBeforeUnmount(() => {
  if (opener && typeof opener.focus === 'function' && document.contains(opener)) opener.focus();
});
</script>
