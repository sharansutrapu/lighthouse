<template>
  <svg
    v-if="icon"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    :stroke-width="strokeWidth"
    :width="size"
    :height="size"
    aria-hidden="true"
  >
    <component
      v-for="(el, index) in icon"
      :is="el.tag"
      :key="index"
      v-bind="el.attrs"
    />
  </svg>
</template>

<script setup>
// Renders one named icon from utils/icons.js as an inline SVG, so icons are
// styled via CSS `color`/`stroke` like text instead of needing separate asset files.
import { computed } from "vue";
import { icons } from "../utils/icons";

const props = defineProps({
  name: { type: String, default: "" },
  // Inline icon elements ([{ tag, attrs }]) for features that bring their own
  // glyph instead of registering one in utils/icons.js.
  elements: { type: Array, default: null },
  size: { type: [Number, String], default: null },
  strokeWidth: { type: [Number, String], default: 2.5 },
});

const icon = computed(() => props.elements ?? icons[props.name] ?? null);
</script>
