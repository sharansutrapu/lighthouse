import { watch, nextTick } from 'vue';
import { focusTarget } from './focusLogic.js';

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

// useModalFocus makes a modal keyboard friendly: focus moves into the dialog
// when it opens (to the control `initial` returns, else the dialog itself), Tab
// stays inside it, and focus returns to whatever opened it when it closes.
// Bind `trapFocus` to the dialog's keydown.
export function useModalFocus(isOpen, dialogRef, initial) {
  let opener = null;
  watch(
    isOpen,
    async (open) => {
      if (open) {
        opener = document.activeElement;
        await nextTick();
        const target = (initial && initial()) || dialogRef.value;
        target?.focus?.();
      } else if (opener) {
        opener.focus?.();
        opener = null;
      }
    },
    { immediate: true },
  );

  const trapFocus = (event) => {
    if (event.key !== 'Tab' || !dialogRef.value) return;
    const items = [...dialogRef.value.querySelectorAll(FOCUSABLE)];
    const target = focusTarget(items.length, items.indexOf(document.activeElement), event.shiftKey);
    if (target !== null) {
      event.preventDefault();
      items[target].focus();
    }
  };
  return { trapFocus };
}
