<template>
  <section v-if="report" class="glass-panel cc-card" aria-labelledby="cc-heading">
    <header class="cc-head">
      <h2 id="cc-heading">Why did it restart?</h2>
      <span class="badge" :class="severityBadge(report)">{{ reasonLabel(report.reason) }}</span>
      <span v-if="loop" class="badge" :class="severityClass(loop.level)">{{ loop.text }}</span>
      <span class="cc-when" :title="fullTime">{{ relative }} · {{ exitLabel(report) }}</span>
    </header>
    <p class="cc-title">{{ report.title }}</p>
    <p v-if="summary" class="cc-summary">{{ summary }}</p>
    <router-link :to="`/crashes/${report.id}`" class="cc-link">View the full crash report →</router-link>
  </section>
</template>

<script setup>
// The "Why did it restart?" card on a container's page: the latest crash report
// for this container, or nothing at all when there is none. It loads on its own,
// after the page, and stays silent on any failure: a card that cannot be filled
// in must never get in the way of the page it sits on.
import { ref, computed, watch } from 'vue';
import { api } from '../_shared/api.js';
import { severityClass } from '../_shared/format.js';
import { reasonLabel, severityBadge, exitLabel, loopBadge, relativeTime } from './crashes.js';

const props = defineProps({
  container: { type: Object, default: null },
});

const report = ref(null);
const summary = ref('');
let request = 0;
let shownFor = '';

const loop = computed(() => loopBadge(report.value));
const relative = computed(() => relativeTime(report.value?.created_at));
const fullTime = computed(() => (report.value?.created_at ? new Date(report.value.created_at).toLocaleString() : ''));

const clip = (text, max) => (text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text);

const load = async () => {
  const mine = ++request;
  const name = props.container?.name;
  // A state change (a restart just happened) refreshes in place; another
  // container's report must never linger.
  if (name !== shownFor) {
    report.value = null;
    summary.value = '';
  }
  shownFor = name || '';
  // Reports are captured where LightHouse runs; a spoke's containers have none.
  if (!name || props.container?.is_remote) {
    report.value = null;
    summary.value = '';
    return;
  }

  const list = await api(`/api/containers/${encodeURIComponent(name)}/crashes?limit=1`);
  if (mine !== request) return;
  const latest = list.ok ? list.data?.reports?.[0] : null;
  if (!latest) {
    report.value = null;
    summary.value = '';
    return;
  }
  if (latest.id !== report.value?.id) summary.value = '';
  report.value = latest;

  const full = await api(`/api/crashes/${latest.id}`);
  if (mine !== request) return;
  if (full.ok && typeof full.data?.explanation?.summary === 'string') {
    summary.value = clip(full.data.explanation.summary, 320);
  }
};

// Reload when the container changes or changes state (a restart just happened).
watch(() => [props.container?.name, props.container?.state], load, { immediate: true });
</script>

<style scoped>
.cc-card {
  margin-top: 1.5rem;
  padding: 1.1rem 1.25rem;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-left: 4px solid var(--warning);
  border-radius: var(--radius-lg, 16px);
}
.cc-head { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; margin-bottom: 0.4rem; }
.cc-head h2 { margin: 0; font-size: 1.05rem; }
.cc-when { color: var(--text-mute); font-size: 0.78rem; margin-left: auto; }
.cc-title { margin: 0.25rem 0; font-weight: 600; }
.cc-summary { margin: 0.25rem 0 0.6rem; color: var(--text-dim); font-size: 0.88rem; line-height: 1.5; max-width: 80ch; }
.cc-link { color: var(--accent); font-weight: 600; font-size: 0.85rem; text-decoration: none; }
.cc-link:hover { text-decoration: underline; }
.cc-link:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }
</style>
