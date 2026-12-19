<template>
  <div class="page-container animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Automation</h1>
        <p class="subtitle">
          Run operations on a timetable, plan maintenance windows, and let guarded rules fix common problems for you: always audited, always with your own permissions.
        </p>
      </div>
    </div>

    <div class="au-stack">
      <div class="tab-switcher au-tabs" role="tablist" aria-label="Automation" @keydown="onTabKeydown">
        <button
          v-for="t in tabs"
          :id="`au-tab-${t.id}`"
          :key="t.id"
          type="button"
          role="tab"
          class="tab-btn"
          :class="{ active: tab === t.id }"
          :aria-selected="tab === t.id ? 'true' : 'false'"
          :aria-controls="`au-panel-${t.id}`"
          :tabindex="tab === t.id ? 0 : -1"
          @click="selectTab(t.id)"
        >
          {{ t.label }}
        </button>
      </div>

      <div v-if="operationsError" class="au-callout warn" role="alert">
        <p>Could not load the list of operations ({{ operationsError }}). You can look around, but rules and schedules cannot be created until it loads.</p>
        <button type="button" class="au-btn au-btn-sm" style="margin-top: 0.5rem" @click="loadOperations">Try again</button>
      </div>

      <div :id="`au-panel-${tab}`" role="tabpanel" :aria-labelledby="`au-tab-${tab}`" tabindex="0">
        <RulesTab v-if="tab === 'rules'" :operations="operations" :is-admin="isAdmin" @show-log="showLog" />
        <SchedulesTab v-else-if="tab === 'schedules'" :operations="operations" :is-admin="isAdmin" />
        <MaintenanceTab v-else-if="tab === 'maintenance'" :is-admin="isAdmin" />
        <LogTab v-else :initial-rule-id="logRuleId" />
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api } from '../_shared/api.js';
import { sharedState } from '../../utils/sharedState';
import './automation.css';
import LogTab from './LogTab.vue';
import MaintenanceTab from './MaintenanceTab.vue';
import RulesTab from './RulesTab.vue';
import SchedulesTab from './SchedulesTab.vue';

const tabs = [
  { id: 'rules', label: 'Rules' },
  { id: 'schedules', label: 'Schedules' },
  { id: 'maintenance', label: 'Maintenance' },
  { id: 'log', label: 'Log' },
];

const route = useRoute();
const router = useRouter();
const operations = ref([]);
const operationsError = ref('');
const logRuleId = ref(null);

const isAdmin = computed(() => !!sharedState.currentUser?.is_admin);
const tab = computed(() => (tabs.some((t) => t.id === route.query.tab) ? route.query.tab : 'rules'));

function selectTab(id) {
  // The log is only pre-filtered when it was opened from a rule.
  if (id !== 'log') logRuleId.value = null;
  if (id !== tab.value) router.replace({ query: { ...route.query, tab: id } });
}

// Arrow keys, Home and End move between the tabs, as in any tab list.
function onTabKeydown(event) {
  const index = tabs.findIndex((t) => t.id === tab.value);
  let next = -1;
  if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
  else if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = tabs.length - 1;
  if (next < 0) return;
  event.preventDefault();
  selectTab(tabs[next].id);
  document.getElementById(`au-tab-${tabs[next].id}`)?.focus();
}

function showLog(ruleId) {
  logRuleId.value = ruleId;
  selectTab('log');
}

async function loadOperations() {
  const res = await api('/api/operations');
  if (res.ok) {
    operations.value = res.data ?? [];
    operationsError.value = '';
  } else {
    operationsError.value = res.error;
  }
}

onMounted(loadOperations);
</script>

<style scoped>
.au-tabs { align-self: flex-start; max-width: 100%; overflow-x: auto; }
</style>
