<template>
  <div class="container-metrics-slot glass">
    <h4>Recent Timeline</h4>
    <div v-if="events.length === 0" class="text-mute" style="font-size: 0.8rem;">No recent events recorded for {{ containerName }}.</div>
    <ul v-else class="mini-tl">
      <li v-for="ev in events" :key="`${ev.id || ev.time}-${ev.title}`">
        <span>{{ ev.title }}</span>
        <small class="text-mute">{{ ev.time ? new Date(ev.time).toLocaleString() : '' }}</small>
      </li>
    </ul>
  </div>
</template>

<script setup>
import { ref, onMounted, computed } from 'vue';
import { apiFetch } from '../utils/apiFetch';

const props = defineProps({
  container: Object,
});

const events = ref([]);
const containerName = computed(() => (props.container?.name || '').replace(/^\//, ''));

onMounted(async () => {
  if (!containerName.value) return;
  try {
    const res = await apiFetch(`/api/timeline?subject=${encodeURIComponent(containerName.value)}&limit=10`);
    if (res.ok) {
      const data = await res.json();
      events.value = Array.isArray(data) ? data : (data.events || []);
    }
  } catch {
    // non-fatal slot
  }
});
</script>

<style scoped>
.container-metrics-slot { padding: 0.9rem; border-radius: 10px; border: 1px solid var(--border); margin-top: 0.75rem; }
.mini-tl { list-style: none; padding: 0; margin: 0.5rem 0 0; display: flex; flex-direction: column; gap: 0.35rem; font-size: 0.8rem; }
.mini-tl li { display: flex; justify-content: space-between; gap: 0.5rem; }
</style>
