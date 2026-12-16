<template>
  <div class="ce-tags">
    <ul v-if="modelValue.length" class="ce-tag-list" :aria-label="`${label}, current entries`">
      <li v-for="(tag, index) in modelValue" :key="`${tag}-${index}`" class="ce-tag" :class="{ 'ce-tag-danger': isDangerous(tag) }">
        <span>{{ tag }}</span>
        <button type="button" class="ce-tag-x" :aria-label="`Remove ${tag}`" :disabled="disabled" @click="remove(index)">✕</button>
      </li>
    </ul>
    <div class="ce-tag-add">
      <input
        :id="id"
        v-model="draft"
        class="ce-input ce-mono"
        type="text"
        :list="suggestions.length ? `${id}-options` : undefined"
        :placeholder="placeholder"
        :aria-label="label"
        :aria-invalid="problem ? 'true' : undefined"
        :aria-describedby="problem ? `${id}-problem` : undefined"
        :disabled="disabled"
        autocomplete="off"
        spellcheck="false"
        @keydown.enter.prevent="add"
      />
      <datalist v-if="suggestions.length" :id="`${id}-options`">
        <option v-for="option in suggestions" :key="option" :value="option" />
      </datalist>
      <button type="button" class="ce-btn ce-btn-secondary ce-btn-sm" :disabled="disabled || !draft.trim()" @click="add">Add</button>
    </div>
    <small v-if="problem" :id="`${id}-problem`" class="ce-error" role="alert">{{ problem }}</small>
    <small v-else-if="hint" class="ce-hint">{{ hint }}</small>
  </div>
</template>

<script setup>
// A list of short strings (capabilities, DNS servers, ...) edited as removable
// chips plus an input. `normalize` canonicalises what is typed, `check` may
// refuse it with a message, and `isDangerous` marks chips that need care.
import { ref, useId } from 'vue';
import './editor.css';

const props = defineProps({
  modelValue: { type: Array, required: true },
  label: { type: String, required: true },
  placeholder: { type: String, default: '' },
  hint: { type: String, default: '' },
  suggestions: { type: Array, default: () => [] },
  normalize: { type: Function, default: (v) => v.trim() },
  check: { type: Function, default: () => '' },
  isDangerous: { type: Function, default: () => false },
  disabled: { type: Boolean, default: false },
});
const emit = defineEmits(['update:modelValue']);

const id = useId();
const draft = ref('');
const problem = ref('');

function add() {
  const value = props.normalize(draft.value);
  if (!value) return;
  if (props.modelValue.includes(value)) {
    problem.value = `${value} is already in the list.`;
    return;
  }
  const refusal = props.check(value);
  if (refusal) {
    problem.value = refusal;
    return;
  }
  problem.value = '';
  draft.value = '';
  emit('update:modelValue', [...props.modelValue, value]);
}

function remove(index) {
  problem.value = '';
  emit('update:modelValue', props.modelValue.filter((_, i) => i !== index));
}
</script>
