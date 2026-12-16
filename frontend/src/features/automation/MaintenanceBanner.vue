<template>
  <div v-if="visible.length" class="mw-banner" role="status" aria-live="polite">
    <div v-for="w in visible" :key="w.id" class="mw-row">
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
        <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" />
      </svg>
      <span class="mw-text">
        <strong>Maintenance in progress: {{ w.name }}</strong>
        <template v-if="w.active_until"> until {{ until(w) }}</template>
        <template v-if="effects(w)"> · {{ effects(w) }}</template>
        <template v-if="w.banner"> — {{ w.banner }}</template>
      </span>
      <router-link class="mw-link" to="/automation?tab=maintenance">Details</router-link>
      <button type="button" class="mw-close" :aria-label="`Hide the notice about ${w.name}`" @click="dismiss(w.id)">Hide</button>
    </div>
  </div>
</template>

<script setup>
// Dashboard notice while a maintenance window is in force. It asks for the
// windows that concern the signed-in person only, says nothing when there are
// none, and never gets in the way: a failed request simply shows nothing.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { api } from '../_shared/api.js';
import { browserTimezone, formatRunTime } from './cron.js';
import { windowEffects } from './forms.js';

const windows = ref([]);
const dismissed = ref(new Set());
let timer = null;

const visible = computed(() => windows.value.filter((w) => !dismissed.value.has(w.id)));
const effects = (w) => windowEffects(w).join(', ');
// A repeating window keeps its own zone; a one-off one is shown in the viewer's.
const until = (w) => formatRunTime(w.active_until, w.recurring ? w.timezone || 'UTC' : browserTimezone());

function dismiss(id) {
  dismissed.value = new Set([...dismissed.value, id]);
}

async function load() {
  const res = await api('/api/maintenance-windows/active');
  windows.value = res.ok && Array.isArray(res.data) ? res.data : [];
}

onMounted(() => {
  load();
  timer = setInterval(() => {
    if (!document.hidden) load();
  }, 60000);
});
onBeforeUnmount(() => clearInterval(timer));
</script>

<style scoped>
.mw-banner { display: flex; flex-direction: column; gap: 0.4rem; margin-bottom: 1rem; }
.mw-row {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  padding: 0.5rem 0.9rem;
  border-radius: var(--radius-md);
  border: 1px solid rgba(var(--warning-rgb), 0.4);
  background: rgba(var(--warning-rgb), 0.1);
  color: var(--text-main);
  font-size: 0.84rem;
}
.mw-row svg { color: var(--warning); flex: none; }
.mw-text { flex: 1 1 auto; min-width: 0; }
.mw-link { color: var(--accent); font-weight: 600; text-decoration: none; white-space: nowrap; }
.mw-link:hover { text-decoration: underline; }
.mw-close {
  border: 0;
  background: none;
  color: var(--text-dim);
  font: inherit;
  font-size: 0.78rem;
  cursor: pointer;
  padding: 0.15rem 0.4rem;
  border-radius: var(--radius-sm);
}
.mw-close:hover { color: var(--text-main); }
.mw-close:focus-visible, .mw-link:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
</style>
