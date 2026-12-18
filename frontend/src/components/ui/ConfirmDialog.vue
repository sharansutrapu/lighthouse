<template>
  <Teleport to="body">
    <Transition name="fade">
      <div
        v-if="confirmState.open"
        class="modal-overlay"
        role="presentation"
        @click.self="handleCancel"
        @keydown="handleKeydown"
      >
        <div
          ref="dialogRef"
          class="modal-content shadow-2xl ux-confirm-dialog"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="titleId"
          :aria-describedby="descId"
          tabindex="-1"
        >
          <div :class="['modal-icon', variantClass]">
            <svg v-if="confirmState.variant === 'danger'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <polyline points="3 6 5 6 21 6"></polyline>
              <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
            </svg>
            <svg v-else-if="confirmState.variant === 'warning'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
              <line x1="12" y1="9" x2="12" y2="13"></line>
              <line x1="12" y1="17" x2="12.01" y2="17"></line>
            </svg>
            <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
          </div>

          <div class="modal-text-center">
            <h3 :id="titleId">{{ confirmState.title }}</h3>
            <p :id="descId">{{ confirmState.message }}</p>
          </div>

          <ul v-if="confirmState.details.length" class="ux-confirm-details">
            <li v-for="(item, idx) in confirmState.details" :key="idx">{{ item }}</li>
          </ul>

          <div v-if="confirmState.requireTyped" class="ux-typed-confirm">
            <label :for="typedInputId" class="ux-typed-label">
              {{ t('confirm.typeToConfirm', { value: confirmState.requireTyped }) }}
            </label>
            <input
              :id="typedInputId"
              ref="typedInputRef"
              v-model="confirmState.typedValue"
              type="text"
              class="premium-input"
              :placeholder="confirmState.requireTyped"
              autocomplete="off"
              @keyup.enter="canConfirm && handleConfirm()"
            />
          </div>

          <div class="modal-divider"></div>
          <div class="modal-actions">
            <button
              ref="cancelBtnRef"
              type="button"
              class="modal-btn cancel"
              @click="handleCancel"
            >
              {{ confirmState.cancelText || t('common.cancel') }}
            </button>
            <button
              type="button"
              :class="['modal-btn', 'confirm', variantClass]"
              :disabled="!canConfirm"
              @click="handleConfirm"
            >
              {{ confirmState.confirmText || t('common.confirm') }}
            </button>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<script setup>
import { computed, nextTick, onUnmounted, ref, watch } from 'vue';
import { confirmState, resolveConfirm } from './useConfirm.js';
import { t } from '../../i18n/index.js';

const titleId = 'ux-confirm-title';
const descId = 'ux-confirm-desc';
const typedInputId = 'ux-confirm-typed-input';

const dialogRef = ref(null);
const cancelBtnRef = ref(null);
const typedInputRef = ref(null);
let previousActiveElement = null;

const variantClass = computed(() => {
  if (confirmState.variant === 'danger') return 'error';
  if (confirmState.variant === 'warning') return 'warning';
  if (confirmState.variant === 'success') return 'success';
  return '';
});

const canConfirm = computed(() => {
  if (!confirmState.requireTyped) return true;
  return confirmState.typedValue.trim() === confirmState.requireTyped;
});

const handleCancel = () => resolveConfirm(false);
const handleConfirm = () => {
  if (!canConfirm.value) return;
  resolveConfirm(true);
};

const getFocusableElements = () => {
  if (!dialogRef.value) return [];
  return Array.from(
    dialogRef.value.querySelectorAll(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    ),
  );
};

const handleKeydown = (e) => {
  if (e.key === 'Escape') {
    e.preventDefault();
    handleCancel();
    return;
  }
  if (e.key === 'Tab') {
    const focusables = getFocusableElements();
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey) {
      if (document.activeElement === first || document.activeElement === dialogRef.value) {
        e.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
};

watch(
  () => confirmState.open,
  async (open) => {
    if (open) {
      previousActiveElement = document.activeElement;
      await nextTick();
      if (confirmState.requireTyped && typedInputRef.value) {
        typedInputRef.value.focus();
      } else if (cancelBtnRef.value) {
        cancelBtnRef.value.focus();
      } else {
        dialogRef.value?.focus();
      }
    } else if (previousActiveElement && typeof previousActiveElement.focus === 'function') {
      previousActiveElement.focus();
      previousActiveElement = null;
    }
  },
);

onUnmounted(() => {
  if (confirmState.open) {
    resolveConfirm(false);
  }
});
</script>

<style scoped>
.ux-confirm-dialog {
  max-width: 460px;
}

.ux-confirm-details {
  margin: 0.5rem 0 0.75rem;
  padding: 0.6rem 0.85rem 0.6rem 1.5rem;
  border-radius: var(--radius-md);
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  font-size: 0.82rem;
  color: var(--text-dim);
  text-align: left;
  max-height: 180px;
  overflow-y: auto;
}

.ux-typed-confirm {
  margin: 0.75rem 0;
  text-align: left;
}

.ux-typed-label {
  display: block;
  font-size: 0.78rem;
  font-weight: 700;
  color: var(--text-dim);
  margin-bottom: 0.4rem;
}

.ux-typed-confirm .premium-input {
  width: 100%;
}

.modal-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}
</style>
