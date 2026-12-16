<template>
  <div class="sf-prune" aria-live="polite">
    <p class="sf-prune-lead">
      <strong>{{ plural(preview.total_count, 'item') }}</strong> ({{ formatBytes(preview.total_bytes) }}) will be deleted.
      Everything else stays. This is exactly the list that will be deleted: if anything changes before you confirm,
      nothing is deleted and you start again.
    </p>

    <section v-for="cat in categories" :key="cat.key" class="sf-prune-cat" :aria-label="cat.title">
      <h4>
        {{ cat.title }}
        <span class="badge badge-dim">{{ cat.data.count }}</span>
        <span class="sf-muted">{{ formatBytes(cat.data.size_bytes) }}</span>
      </h4>
      <p class="sf-hint">
        <template v-if="cat.data.exact">Deleted exactly as listed.</template>
        <template v-else>Docker removes these itself within the same protections, so the real list can differ slightly.</template>
      </p>

      <div v-if="candidatesOf(cat).length" class="sf-table-wrap">
        <table class="sf-table">
          <caption class="sr-only">{{ cat.title }} that will be deleted</caption>
          <thead>
            <tr><th scope="col">Name</th><th scope="col">Size</th><th scope="col">Age</th><th scope="col">Belongs to</th></tr>
          </thead>
          <tbody>
            <tr v-for="it in candidatesOf(cat)" :key="it.id">
              <td>
                {{ it.name }}
                <span v-if="it.detail" class="sf-muted sf-prune-detail">{{ it.detail }}</span>
              </td>
              <td>{{ formatBytes(it.size_bytes) }}</td>
              <td>{{ ageLabel(it.age_seconds) || '—' }}</td>
              <td>{{ [it.project, it.owner].filter(Boolean).join(' · ') || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="sf-state">Nothing to delete here.</p>
      <p v-if="cat.data.truncated" class="sf-hint">Only the largest are listed; all {{ cat.data.count }} are included.</p>

      <details v-if="protectedOf(cat).length" class="sf-prune-kept">
        <summary>{{ protectedOf(cat).length }} kept</summary>
        <ul>
          <li v-for="it in protectedOf(cat)" :key="it.id">
            {{ it.name }} <span class="sf-muted">— {{ reasonsText(it) }}</span>
          </li>
        </ul>
      </details>
    </section>

    <div v-if="needsAck" class="sf-prune-warn" role="alert">
      <p>
        <strong>Volumes can hold data that cannot be recovered.</strong>
        Check the list of volumes above: each one listed here is deleted for good, contents included.
      </p>
      <label class="sf-check">
        <input type="checkbox" :checked="acknowledged" @change="$emit('update:acknowledged', $event.target.checked)" />
        I have checked the volumes and want them deleted permanently.
      </label>
    </div>

    <p v-if="notes.length" class="sf-hint">{{ notes.join(' ') }}</p>
    <p class="sf-hint">This preview is valid until {{ validUntil }}.</p>
  </div>
</template>

<script setup>
import { computed } from 'vue';
import { plural } from '../_shared/format.js';
import { formatBytes, previewCategories, candidatesOf, protectedOf, reasonsText, ageLabel, needsAcknowledgement } from './prune.js';
import './safety.css';

// The list a clean-up would delete, as returned by GET /api/system/prune/preview.
// The parent owns the buttons; this panel only shows the list and collects the
// acknowledgement for volumes.
const props = defineProps({
  preview: { type: Object, required: true },
  acknowledged: { type: Boolean, default: false },
});
defineEmits(['update:acknowledged']);

const categories = computed(() => previewCategories(props.preview));
const needsAck = computed(() => needsAcknowledgement(props.preview));
const notes = computed(() => props.preview.notes || []);
const validUntil = computed(() => {
  const t = Date.parse(props.preview.expires_at);
  return Number.isNaN(t) ? 'a few minutes from now' : new Date(t).toLocaleTimeString();
});
</script>
