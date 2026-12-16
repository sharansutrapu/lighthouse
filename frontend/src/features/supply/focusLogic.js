// focusTarget decides where Tab (or Shift+Tab) should go inside a dialog that
// holds `count` focusable controls, when `current` is the active one (-1 when the
// dialog itself has focus). It returns the index to focus, or null to let the
// browser move focus as usual. Wrapping at the ends keeps keyboard focus inside
// an open modal.
export function focusTarget(count, current, backwards) {
  if (count <= 0) return null;
  if (current < 0) return backwards ? count - 1 : 0;
  if (!backwards && current === count - 1) return 0;
  if (backwards && current === 0) return count - 1;
  return null;
}
