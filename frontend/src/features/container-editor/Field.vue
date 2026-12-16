<template>
  <div class="ce-field">
    <label v-if="label" :for="id" class="ce-label">{{ label }}<span v-if="required" class="ce-req" aria-hidden="true"> *</span></label>
    <slot :id="id" :describedby="describedby" :invalid="!!error" />
    <small v-if="hint" :id="`${id}-hint`" class="ce-hint">{{ hint }}</small>
    <small v-if="error" :id="`${id}-error`" class="ce-error" role="alert">{{ error }}</small>
  </div>
</template>

<script setup>
// A labelled form control. The control itself comes in through the default slot,
// which receives the generated `id` (so the label points at it) and the ids of
// the hint and error text (so assistive technology reads them with the control).
import { computed, useId } from 'vue';
import './editor.css';

const props = defineProps({
  label: { type: String, default: '' },
  hint: { type: String, default: '' },
  error: { type: String, default: '' },
  required: { type: Boolean, default: false },
});

const id = useId();
const describedby = computed(() => {
  const ids = [];
  if (props.hint) ids.push(`${id}-hint`);
  if (props.error) ids.push(`${id}-error`);
  return ids.length ? ids.join(' ') : undefined;
});
</script>
