<template>
  <aside v-if="explanation" class="sf-explain" :class="'sf-explain-' + explanation.severity" aria-label="What this error means">
    <h4>{{ explanation.title }}</h4>
    <p><strong>Why it happens:</strong> {{ explanation.cause }}</p>
    <p><strong>How to fix it:</strong> {{ explanation.fix }}</p>
  </aside>
</template>

<script setup>
import './safety.css';

// Renders an Explanation ({ code, title, cause, fix, severity }) produced by the
// backend's error explainer. Also used as a feature slot component, where the
// page hands it the explanation as its only prop.
defineProps({ explanation: { type: Object, default: null } });
</script>
