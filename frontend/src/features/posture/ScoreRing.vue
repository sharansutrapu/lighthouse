<template>
  <svg class="pst-ring" viewBox="0 0 124 124" role="img" :aria-label="label">
    <circle class="pst-ring-track" cx="62" cy="62" r="52" fill="none" stroke-width="10" />
    <circle
      v-if="hasScore"
      class="pst-ring-value"
      cx="62"
      cy="62"
      r="52"
      fill="none"
      stroke-width="10"
      stroke-linecap="round"
      transform="rotate(-90 62 62)"
      :stroke="color"
      :stroke-dasharray="geometry.circumference"
      :stroke-dashoffset="geometry.dashOffset"
    />
    <text class="pst-ring-number" x="62" y="66" text-anchor="middle">{{ hasScore ? score : '–' }}</text>
    <text class="pst-ring-of" x="62" y="84" text-anchor="middle">{{ hasScore ? 'out of 100' : 'no score' }}</text>
  </svg>
</template>

<script setup>
// The score as a ring, coloured by grade. The numbers are also in the label
// so the score is available without sight of the colours.
import { computed } from 'vue';
import { gradeLabel, ringGeometry, scoreColor } from './postureHelpers.js';
import './posture.css';

const props = defineProps({
  score: { type: Number, default: null },
  grade: { type: String, default: '' },
});

const hasScore = computed(() => typeof props.score === 'number' && Number.isFinite(props.score));
const geometry = computed(() => ringGeometry(props.score ?? 0, 52));
const color = computed(() => scoreColor(props.score, props.grade));
const label = computed(() => (hasScore.value ? `Posture score ${props.score} out of 100: ${gradeLabel(props.score, props.grade)}` : 'No posture score yet'));
</script>
