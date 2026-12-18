<template>
  <Transition name="slide-up">
    <div
      v-if="sharedState.toast.visible"
      :class="['toast-notification', sharedState.toast.type]"
      role="status"
      aria-live="polite"
      aria-atomic="true"
    >
      <div class="toast-icon" aria-hidden="true">
        <svg
          v-if="sharedState.toast.type === 'success'"
          viewBox="0 0 24 24"
          width="22"
          height="22"
          stroke="currentColor"
          stroke-width="2.5"
          fill="none"
        >
          <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path>
          <polyline points="22 4 12 14.01 9 11.01"></polyline>
        </svg>
        <svg
          v-else-if="sharedState.toast.type === 'warning'"
          viewBox="0 0 24 24"
          width="22"
          height="22"
          stroke="currentColor"
          stroke-width="2.5"
          fill="none"
        >
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
          <line x1="12" y1="9" x2="12" y2="13"></line>
          <line x1="12" y1="17" x2="12.01" y2="17"></line>
        </svg>
        <svg
          v-else
          viewBox="0 0 24 24"
          width="22"
          height="22"
          stroke="currentColor"
          stroke-width="2.5"
          fill="none"
        >
          <circle cx="12" cy="12" r="10"></circle>
          <line x1="15" y1="9" x2="9" y2="15"></line>
          <line x1="9" y1="9" x2="15" y2="15"></line>
        </svg>
      </div>
      <div class="toast-content">
        <h4>{{ sharedState.toast.title }}</h4>
        <p>{{ sharedState.toast.message }}</p>
      </div>
      <button
        type="button"
        class="toast-close"
        :aria-label="t('common.close')"
        @click="sharedState.toast.visible = false"
      >
        <svg
          viewBox="0 0 24 24"
          width="18"
          height="18"
          stroke="currentColor"
          stroke-width="2.5"
          fill="none"
        >
          <line x1="18" y1="6" x2="6" y2="18"></line>
          <line x1="6" y1="6" x2="18" y2="18"></line>
        </svg>
      </button>
    </div>
  </Transition>
</template>

<script setup>
import { sharedState } from '../../utils/sharedState';
import { t } from '../../i18n/index.js';
</script>
