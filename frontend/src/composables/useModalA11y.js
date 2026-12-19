import { watch, onUnmounted, nextTick, toValue } from 'vue';

const FOCUSABLE = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',');

// Open modals, topmost last: only the topmost one reacts to Escape/Tab, so a
// dialog stacked on another one does not close both at once.
const openModals = [];

// useModalA11y gives a modal dialog keyboard behaviour: focus moves into it
// when it opens, Tab/Shift+Tab stay inside it, Escape closes it and focus
// returns to the element that opened it. `isOpen` is a ref or getter, `root`
// a ref (or getter) to the dialog element and `onClose` the close callback.
export function useModalA11y(isOpen, root, onClose) {
  let previouslyFocused = null;
  let entry = null;

  const focusables = () => {
    const el = toValue(root);
    if (!el) return [];
    return [...el.querySelectorAll(FOCUSABLE)].filter((node) => node.offsetParent !== null || node === document.activeElement);
  };

  const onKeydown = (event) => {
    if (openModals[openModals.length - 1] !== entry) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      if (typeof onClose === 'function') onClose();
      return;
    }
    if (event.key !== 'Tab') return;
    const nodes = focusables();
    const el = toValue(root);
    if (nodes.length === 0) {
      event.preventDefault();
      el?.focus?.();
      return;
    }
    const first = nodes[0];
    const last = nodes[nodes.length - 1];
    const active = document.activeElement;
    if (event.shiftKey && (active === first || !el?.contains(active))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !el?.contains(active))) {
      event.preventDefault();
      first.focus();
    }
  };

  const attach = async () => {
    if (entry) return;
    entry = {};
    openModals.push(entry);
    previouslyFocused = document.activeElement;
    document.addEventListener('keydown', onKeydown, true);
    await nextTick();
    const el = toValue(root);
    if (!el || el.contains(document.activeElement)) return;
    const [first] = focusables();
    if (first) first.focus();
    else {
      if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '-1');
      el.focus();
    }
  };

  const detach = () => {
    if (!entry) return;
    document.removeEventListener('keydown', onKeydown, true);
    const index = openModals.indexOf(entry);
    if (index >= 0) openModals.splice(index, 1);
    entry = null;
    const target = previouslyFocused;
    previouslyFocused = null;
    if (target && typeof target.focus === 'function' && document.contains(target)) target.focus();
  };

  watch(() => !!toValue(isOpen), (open) => (open ? attach() : detach()), { immediate: true, flush: 'post' });
  onUnmounted(detach);
}
