<template>
  <Transition name="slide-up">
    <div
      v-if="sharedState.toast.visible"
      :class="['toast-notification', sharedState.toast.type]"
      :role="sharedState.toast.type === 'error' ? 'alert' : 'status'"
      :aria-live="sharedState.toast.type === 'error' ? 'assertive' : 'polite'"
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

<style>
.toast-notification {
  position: fixed;
  top: 1.25rem;
  right: 1.25rem;
  display: flex;
  align-items: flex-start;
  gap: 0.85rem;
  padding: 0.9rem 1.1rem;
  min-width: 300px;
  max-width: 400px;
  background: var(--glass-bg);
  backdrop-filter: blur(16px);
  -webkit-backdrop-filter: blur(16px);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: 0 16px 40px var(--shadow);
  z-index: 9999;
}
.toast-notification.success { border-left: 4px solid var(--success); }
.toast-notification.warning { border-left: 4px solid var(--warning); }
.toast-notification.error { border-left: 4px solid var(--error); }
.toast-icon { margin-top: 0.1rem; flex-shrink: 0; }
.toast-notification.success .toast-icon { color: var(--success); }
.toast-notification.warning .toast-icon { color: var(--warning); }
.toast-notification.error .toast-icon { color: var(--error); }
.toast-content { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.toast-content h4 { margin: 0; font-size: 0.9rem; font-weight: 700; color: var(--text-main); }
.toast-content p {
  margin: 0.25rem 0 0;
  font-size: 0.85rem;
  font-weight: 500;
  color: var(--text-mute);
  line-height: 1.5;
}
.toast-close {
  padding: 0.25rem;
  background: transparent;
  border: none;
  color: var(--text-mute);
  cursor: pointer;
  transition: all 0.2s;
  opacity: 0.6;
}
.toast-close:hover { opacity: 1; color: var(--text-main); transform: scale(1.05); }

.slide-up-enter-active,
.slide-up-leave-active { transition: all 0.4s cubic-bezier(0.23, 1, 0.32, 1); }
.slide-up-enter-from { opacity: 0; transform: translateY(-20px) translateX(20px) scale(0.9); }
.slide-up-leave-to { opacity: 0; transform: translateY(-20px) scale(0.9); }

@media (max-width: 480px) {
  .toast-notification { top: 1rem; right: 1rem; left: 1rem; min-width: 0; max-width: none; }
}
</style>
