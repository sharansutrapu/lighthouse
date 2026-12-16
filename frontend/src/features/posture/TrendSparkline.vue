<template>
  <svg v-if="shape" class="pst-spark" viewBox="0 0 160 40" preserveAspectRatio="none" role="img" :aria-label="label">
    <path class="pst-spark-area" :d="shape.area" :fill="color" />
    <path class="pst-spark-line" :d="shape.line" :stroke="color" />
  </svg>
  <p v-else class="pst-muted pst-small" style="margin: 0">The trend appears after a second evaluation.</p>
</template>

<script setup>
// Score history of the host as a small line. Drawn from the server's trend
// ([{ time, score }], oldest first).
import { computed } from 'vue';
import { scoreColor, sparkline } from './postureHelpers.js';
import './posture.css';

const props = defineProps({
  trend: { type: Array, default: () => [] },
  score: { type: Number, default: null },
  grade: { type: String, default: '' },
});

const shape = computed(() => sparkline(props.trend, 160, 40, 3));
const color = computed(() => scoreColor(props.score, props.grade));
const label = computed(() => {
  const t = props.trend || [];
  if (t.length < 2) return 'Score trend';
  return `Score trend over ${t.length} evaluations, from ${t[0].score} to ${t[t.length - 1].score}`;
});
</script>
