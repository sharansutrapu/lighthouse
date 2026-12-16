<template>
  <div class="ce-rows">
    <p v-if="rows.length === 0" class="ce-empty">{{ emptyText }}</p>
    <div
      v-for="(row, index) in rows"
      :key="row.id"
      class="ce-row"
      role="group"
      :aria-label="`${itemLabel} ${index + 1}`"
    >
      <div class="ce-row-fields">
        <slot :row="row" :index="index" />
      </div>
      <div class="ce-row-actions">
        <button
          type="button"
          class="ce-icon-btn"
          :aria-label="`Remove ${itemLabel.toLowerCase()} ${index + 1}`"
          :title="removeTitle(row)"
          :disabled="disabled || !canRemove(row)"
          @click="$emit('remove', index)"
        >
          ✕
        </button>
      </div>
    </div>
    <button
      v-if="!hideAdd"
      type="button"
      class="ce-btn ce-btn-secondary ce-btn-sm ce-add"
      :disabled="disabled || addDisabled"
      @click="$emit('add')"
    >
      + {{ addLabel }}
    </button>
    <slot name="after" />
  </div>
</template>

<script setup>
// A list of editable rows with an add button and a remove button per row. The
// rows' own fields come in through the default slot.
import './editor.css';

const props = defineProps({
  rows: { type: Array, required: true },
  itemLabel: { type: String, default: 'Row' },
  addLabel: { type: String, default: 'Add' },
  emptyText: { type: String, default: 'Nothing here yet.' },
  disabled: { type: Boolean, default: false },
  addDisabled: { type: Boolean, default: false },
  hideAdd: { type: Boolean, default: false },
  // A row may be kept in place (for example the primary network) by returning false.
  canRemove: { type: Function, default: () => true },
  removeReason: { type: Function, default: () => '' },
});
defineEmits(['add', 'remove']);

const removeTitle = (row) => (props.canRemove(row) ? 'Remove' : props.removeReason(row));
</script>
