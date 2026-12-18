import { reactive } from 'vue';

export const confirmState = reactive({
  open: false,
  title: 'Confirm Action',
  message: '',
  confirmText: 'Confirm',
  cancelText: 'Cancel',
  variant: 'default', // 'default' | 'danger' | 'warning' | 'success'
  requireTyped: '',
  typedValue: '',
  details: [],
});

let pendingResolve = null;

export function confirmDialog(options = {}) {
  if (pendingResolve) {
    pendingResolve(false);
    pendingResolve = null;
  }

  confirmState.title = options.title || 'Confirm Action';
  confirmState.message = options.message || '';
  confirmState.confirmText = options.confirmText || 'Confirm';
  confirmState.cancelText = options.cancelText || 'Cancel';
  confirmState.variant = options.variant || 'default';
  confirmState.requireTyped = options.requireTyped || '';
  confirmState.typedValue = '';
  confirmState.details = Array.isArray(options.details) ? options.details : [];
  confirmState.open = true;

  return new Promise((resolve) => {
    pendingResolve = resolve;
  });
}

export function resolveConfirm(confirmed) {
  const resolve = pendingResolve;
  pendingResolve = null;
  confirmState.open = false;
  confirmState.typedValue = '';
  if (resolve) {
    resolve(Boolean(confirmed));
  }
}

export function useConfirm() {
  return {
    confirmState,
    confirm: confirmDialog,
    resolveConfirm,
  };
}
