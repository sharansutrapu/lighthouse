import { nextTick, onUnmounted, watch } from 'vue';

const FOCUSABLE = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',');

// focusableWithin lists the tabbable elements of a dialog that are currently visible.
export function focusableWithin(root) {
  if (!root) return [];
  return Array.from(root.querySelectorAll(FOCUSABLE)).filter((el) => el.offsetParent !== null || el === document.activeElement);
}

// nextFocusTarget returns the element Tab (or Shift+Tab) should wrap to, or
// null when the browser's default movement stays inside the dialog.
export function nextFocusTarget(focusables, active, dialog, shift) {
  if (!focusables.length) return null;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (shift && (active === first || active === dialog || !focusables.includes(active))) return last;
  if (!shift && (active === last || !focusables.includes(active))) return first;
  return null;
}

// useModalA11y gives a modal dialog the standard keyboard behaviour: focus
// moves into the dialog when it opens and back to the trigger when it closes,
// Tab stays inside it, and Escape closes it.
//   isOpen    ref or getter telling whether the dialog is shown
//   dialogRef ref to the element with role="dialog"
//   onClose   called on Escape (omit for dialogs that must not be dismissed)
// Bind the returned onKeydown to the overlay element's @keydown.
export function useModalA11y(isOpen, dialogRef, { onClose, initialFocus } = {}) {
  let previous = null;

  const restoreFocus = () => {
    const el = previous;
    previous = null;
    if (el && typeof el.focus === 'function' && document.contains(el)) el.focus();
  };

  const onKeydown = (e) => {
    if (e.key === 'Escape' && onClose) {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key !== 'Tab') return;
    const target = nextFocusTarget(focusableWithin(dialogRef.value), document.activeElement, dialogRef.value, e.shiftKey);
    if (target) {
      e.preventDefault();
      target.focus();
    }
  };

  watch(
    isOpen,
    async (open) => {
      if (open) {
        previous = document.activeElement;
        await nextTick();
        const dialog = dialogRef.value;
        if (!dialog) return;
        const preferred = initialFocus ? dialog.querySelector(initialFocus) : null;
        const body = dialog.querySelector('input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled])');
        (preferred || body || focusableWithin(dialog)[0] || dialog).focus();
      } else {
        restoreFocus();
      }
    },
    { flush: 'post' },
  );

  onUnmounted(restoreFocus);

  return { onKeydown };
}
