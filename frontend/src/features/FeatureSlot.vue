<template>
  <component
    :is="entry.component"
    v-for="entry in entries"
    :key="entry.key"
    v-bind="context"
  />
</template>

<script setup>
// Renders the components features registered for a named slot of an existing
// page (see features/nav.js buildSlots for the slot list). Pages stay ignorant
// of individual features: they only expose a slot and its context.
import { computed } from 'vue';
import { featureSlots } from './registry';
import { visibleSlots } from './nav';
import { sharedState } from '../utils/sharedState';

const props = defineProps({
  name: { type: String, required: true },
  // Props handed to every component in the slot, e.g. { container }.
  context: { type: Object, default: () => ({}) },
});

const entries = computed(() => visibleSlots(featureSlots, props.name, sharedState.currentUser, sharedState));
</script>
