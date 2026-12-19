<template>
  <div class="ce-change-groups">
    <section v-for="group in groups" :key="group.id" class="ce-group" :aria-label="`${group.label} changes`">
      <h3>
        {{ group.label }}
        <span v-if="group.risk" class="badge" :class="severityClass(group.risk)">{{ group.risk }}</span>
      </h3>
      <ul class="ce-change-list">
        <li v-for="change in group.changes" :key="change.path" class="ce-change" :class="`risk-${change.risk}`">
          <div class="ce-change-head">
            <span aria-hidden="true">{{ KIND_SYMBOL[change.kind] || '~' }}</span>
            <strong>{{ changeLabel(change.path) }}</strong>
            <span class="badge" :class="severityClass(change.risk)">{{ change.risk }} risk</span>
            <span v-if="change.in_place" class="badge badge-dim">in place</span>
            <span class="ce-sr-only">{{ KIND_WORD[change.kind] || 'changed' }}</span>
          </div>
          <div v-if="change.old !== '' || change.new !== ''" class="ce-change-values">
            <del v-if="change.old !== ''">{{ change.old }}</del>
            <ins v-if="change.new !== ''">{{ change.new }}</ins>
          </div>
        </li>
      </ul>
    </section>
  </div>
</template>

<script setup>
// The changes of a plan, grouped by form section, each with its risk.
import { computed } from 'vue';
import { severityClass } from '../_shared/format.js';
import { groupChanges, changeLabel } from './editorChanges.js';
import './editor.css';

const props = defineProps({
  changes: { type: Array, default: () => [] },
});

const KIND_SYMBOL = { added: '+', removed: '−', changed: '~' };
const KIND_WORD = { added: 'added', removed: 'removed', changed: 'changed' };

const groups = computed(() => groupChanges(props.changes));
</script>
