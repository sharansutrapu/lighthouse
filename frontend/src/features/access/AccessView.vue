<template>
  <div class="acc-page animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Access</h1>
        <p class="subtitle">
          Find out what an account can do with a container and exactly why, and preview a visibility pattern change before
          you save it.
        </p>
      </div>
    </div>

    <div class="acc-tabs" role="tablist" aria-label="Access tools" @keydown="onTabKey">
      <button
        v-for="t in tabs"
        :id="`access-tab-${t.id}`"
        :key="t.id"
        class="acc-tab"
        role="tab"
        type="button"
        :aria-selected="tab === t.id"
        :aria-controls="`access-panel-${t.id}`"
        :tabindex="tab === t.id ? 0 : -1"
        @click="tab = t.id"
      >
        {{ t.label }}
      </button>
    </div>

    <div id="access-panel-explain" role="tabpanel" aria-labelledby="access-tab-explain" :hidden="tab !== 'explain'">
      <ExplainPanel v-if="seen.explain" />
    </div>
    <div id="access-panel-simulate" role="tabpanel" aria-labelledby="access-tab-simulate" :hidden="tab !== 'simulate'">
      <SimulatorPanel v-if="seen.simulate" />
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, watch } from 'vue';
import ExplainPanel from './ExplainPanel.vue';
import SimulatorPanel from './SimulatorPanel.vue';
import './access.css';

const tabs = [
  { id: 'explain', label: 'Explain access' },
  { id: 'simulate', label: 'Pattern simulator' },
];

const tab = ref('explain');
// A tab's panel is built the first time it is opened and then kept, so the
// results survive switching back and forth.
const seen = reactive({ explain: true, simulate: false });
watch(tab, (id) => {
  seen[id] = true;
});

// Arrow keys move between tabs, as a tab list should.
const onTabKey = (event) => {
  const index = tabs.findIndex((t) => t.id === tab.value);
  let next = index;
  if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
  else if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
  else return;
  event.preventDefault();
  tab.value = tabs[next].id;
  document.getElementById(`access-tab-${tabs[next].id}`)?.focus();
};
</script>
