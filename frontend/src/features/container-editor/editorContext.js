// The sections of the editor form share one context, provided by the page, so
// each section is a small component that only knows its own fields.
import { inject } from 'vue';

export const EDITOR_KEY = Symbol('container-editor');

// useEditor returns { form, errors, readOnly, canDanger, baseline }.
export function useEditor() {
  const ctx = inject(EDITOR_KEY);
  if (!ctx) throw new Error('The editor sections must be used inside the container editor page.');
  return ctx;
}
