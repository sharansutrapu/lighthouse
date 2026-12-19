import { watch, nextTick, onBeforeUnmount } from 'vue';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

// useDialogKeys gives a modal what a native dialog has: Escape closes it, Tab
// stays inside it, and focus goes back to the control that opened it. The
// listener sits on the document, so it keeps working when the focused button
// becomes disabled while a request is running.
export function useDialogKeys(openRef, rootRef, close) {
  let opener = null;

  const onKeydown = (event) => {
    const root = rootRef.value;
    if (!root) return;
    if (event.key === 'Escape') {
      event.stopPropagation();
      close();
      return;
    }
    if (event.key !== 'Tab') return;
    const items = [...root.querySelectorAll(FOCUSABLE)];
    if (!items.length) {
      event.preventDefault();
      root.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;
    if (!root.contains(active)) {
      event.preventDefault();
      first.focus();
    } else if (event.shiftKey && active === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && active === last) {
      event.preventDefault();
      first.focus();
    }
  };

  const stop = () => document.removeEventListener('keydown', onKeydown, true);

  watch(openRef, async (open) => {
    if (open) {
      opener = document.activeElement;
      document.addEventListener('keydown', onKeydown, true);
      await nextTick();
      const root = rootRef.value;
      if (root && !root.contains(document.activeElement)) (root.querySelector(FOCUSABLE) ?? root).focus();
    } else {
      stop();
      if (opener && typeof opener.focus === 'function' && document.contains(opener)) opener.focus();
      opener = null;
    }
  });

  onBeforeUnmount(stop);
}
