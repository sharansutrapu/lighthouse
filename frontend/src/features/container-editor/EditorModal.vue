<template>
  <Teleport to="body">
    <div class="ce-modal-overlay" :class="{ 'is-drawer': drawer }" @mousedown.self="close">
      <div
        ref="dialog"
        class="ce-modal"
        :class="[size === 'lg' ? 'ce-modal-lg' : '', drawer ? 'ce-modal-drawer' : '']"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        tabindex="-1"
        @keydown="trapTab"
      >
        <header class="ce-modal-head">
          <h2 :id="titleId">{{ title }}</h2>
          <button type="button" class="ce-icon-btn" aria-label="Close dialog" :disabled="busy" @click="close">✕</button>
        </header>
        <div class="ce-modal-body">
          <slot />
        </div>
        <footer v-if="$slots.footer" class="ce-modal-foot">
          <slot name="footer" />
        </footer>
      </div>
    </div>
  </Teleport>
</template>

<script>
// Every open dialog, topmost last. Only the topmost reacts to Escape and keeps
// keyboard focus, so a dialog opened from a drawer closes before the drawer does.
const openDialogs = [];
</script>

<script setup>
// An accessible dialog: it is announced as a modal, keeps keyboard focus inside
// while open, closes on Escape (unless busy) and returns focus to whatever
// opened it. `drawer` docks it to the right edge.
import { nextTick, onBeforeUnmount, onMounted, ref, useId } from 'vue';
import './editor.css';

const props = defineProps({
  title: { type: String, required: true },
  size: { type: String, default: 'md' },
  drawer: { type: Boolean, default: false },
  // While busy the dialog cannot be dismissed: a request is in flight.
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(['close']);

const titleId = useId();
const dialog = ref(null);
let opener = null;

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function close() {
  if (!props.busy) emit('close');
}

const self = { el: null };
const isTop = () => openDialogs[openDialogs.length - 1] === self;

function onDocumentKeydown(event) {
  if (event.key === 'Escape' && isTop()) {
    event.preventDefault();
    close();
  }
}

// Focus that lands outside the topmost dialog (for example on <body> after a
// nested dialog closed) is pulled back in, as aria-modal promises.
function onFocusIn(event) {
  if (!isTop() || !dialog.value || dialog.value.contains(event.target)) return;
  (dialog.value.querySelector(FOCUSABLE) || dialog.value).focus();
}

function trapTab(event) {
  if (event.key !== 'Tab' || !dialog.value) return;
  const nodes = [...dialog.value.querySelectorAll(FOCUSABLE)];
  if (nodes.length === 0) {
    event.preventDefault();
    dialog.value.focus();
    return;
  }
  const first = nodes[0];
  const last = nodes[nodes.length - 1];
  const active = document.activeElement;
  if (event.shiftKey && (active === first || active === dialog.value)) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && active === last) {
    event.preventDefault();
    first.focus();
  }
}

onMounted(async () => {
  opener = document.activeElement;
  self.el = dialog.value;
  openDialogs.push(self);
  document.addEventListener('keydown', onDocumentKeydown);
  document.addEventListener('focusin', onFocusIn);
  await nextTick();
  (dialog.value?.querySelector('[data-autofocus]') || dialog.value)?.focus();
});

onBeforeUnmount(() => {
  document.removeEventListener('keydown', onDocumentKeydown);
  document.removeEventListener('focusin', onFocusIn);
  const index = openDialogs.indexOf(self);
  if (index >= 0) openDialogs.splice(index, 1);
  const usable = opener && opener !== document.body && document.contains(opener) && !opener.disabled && typeof opener.focus === 'function';
  if (usable) opener.focus();
  else openDialogs[openDialogs.length - 1]?.el?.focus();
});
</script>
