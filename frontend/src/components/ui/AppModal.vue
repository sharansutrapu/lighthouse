<template>
  <Teleport to="body">
    <Transition name="fade">
      <div
        v-if="modelValue"
        class="modal-overlay"
        role="presentation"
        @click.self="close"
        @keydown="handleKeydown"
      >
        <div
          ref="dialogRef"
          class="modal-content shadow-2xl ux-app-modal"
          :style="{ maxWidth }"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="titleId"
          tabindex="-1"
        >
          <div class="ux-modal-header">
            <h3 :id="titleId" class="ux-modal-title">{{ title }}</h3>
            <button
              type="button"
              class="close-btn"
              :aria-label="t('common.close')"
              @click="close"
            >
              ✕
            </button>
          </div>
          <div class="ux-modal-body">
            <slot />
          </div>
          <div v-if="$slots.footer" class="ux-modal-footer">
            <slot name="footer" />
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<script setup>
import { nextTick, ref, watch } from 'vue';
import { t } from '../../i18n/index.js';

const props = defineProps({
  modelValue: {
    type: Boolean,
    default: false,
  },
  title: {
    type: String,
    default: '',
  },
  maxWidth: {
    type: String,
    default: '540px',
  },
});

const emit = defineEmits(['update:modelValue', 'close']);

const titleId = `ux-modal-title-${Math.random().toString(36).slice(2, 8)}`;
const dialogRef = ref(null);
let previousActiveElement = null;

const close = () => {
  emit('update:modelValue', false);
  emit('close');
};

const handleKeydown = (e) => {
  if (e.key === 'Escape') {
    e.preventDefault();
    close();
    return;
  }
  if (e.key === 'Tab' && dialogRef.value) {
    const focusables = Array.from(
      dialogRef.value.querySelectorAll(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    );
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && (document.activeElement === first || document.activeElement === dialogRef.value)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
};

watch(
  () => props.modelValue,
  async (open) => {
    if (open) {
      previousActiveElement = document.activeElement;
      await nextTick();
      const firstInput = dialogRef.value?.querySelector('input, textarea, select, button');
      if (firstInput) firstInput.focus();
      else dialogRef.value?.focus();
    } else if (previousActiveElement && typeof previousActiveElement.focus === 'function') {
      previousActiveElement.focus();
      previousActiveElement = null;
    }
  },
);
</script>

<style scoped>
.ux-app-modal {
  text-align: left;
  width: 100%;
}

.ux-modal-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  margin-bottom: 1rem;
}

.ux-modal-title {
  margin: 0;
  font-size: 1.1rem;
  font-weight: 800;
}

.ux-modal-footer {
  margin-top: 1.25rem;
  display: flex;
  justify-content: flex-end;
  gap: 0.75rem;
}
</style>
