<template>
  <div class="page-view inbox-view animate-fade-in">
    <section class="page-hero">
      <div class="page-hero-body">
        <div class="page-hero-copy">
          <span class="page-hero-eyebrow">Triage</span>
          <h1>Attention Inbox</h1>
          <p class="page-hero-sub">
            What needs a person right now, most urgent first, with the evidence and a safe next step. Items close by
            themselves when the cause is gone.
          </p>
        </div>
        <div class="page-hero-stats" role="group" aria-label="Open items by severity">
          <div
            v-for="s in heroStats"
            :key="s.severity"
            class="page-hero-stat"
            :class="`inbox-stat-${s.severity}`"
          >
            <span class="page-hero-stat-val">{{ s.count }}</span>
            <span class="page-hero-stat-lbl">{{ s.label }}</span>
          </div>
        </div>
        <div class="page-hero-actions">
          <button type="button" class="page-btn" :disabled="loading" @click="reload">Refresh</button>
        </div>
      </div>
      <div class="page-hero-mesh" aria-hidden="true"></div>
    </section>

    <section class="page-panel" aria-label="Inbox">
      <div class="page-toolbar">
        <div class="page-filter-pills" role="tablist" aria-label="Inbox views" @keydown="onTabKeydown">
          <button
            v-for="t in TABS"
            :id="`inbox-tab-${t.id}`"
            :key="t.id"
            type="button"
            role="tab"
            class="page-filter-pill"
            :class="{ active: tab === t.id }"
            :aria-selected="tab === t.id"
            :aria-controls="'inbox-panel'"
            :tabindex="tab === t.id ? 0 : -1"
            @click="selectTab(t.id)"
          >
            {{ t.label }}
            <span v-if="t.id === 'open' && summaryLoaded" class="pill-count">{{ openCount }}</span>
          </button>
        </div>
        <span class="inbox-updated" aria-live="polite">{{ updatedText }}</span>
      </div>

      <div id="inbox-panel" role="tabpanel" :aria-labelledby="`inbox-tab-${tab}`" :aria-busy="loading">
        <div v-if="loading && items.length === 0" class="inbox-state" role="status">
          <h3>Loading the inbox…</h3>
        </div>

        <div v-else-if="error && items.length === 0" class="inbox-state is-error" role="alert">
          <span class="inbox-state-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.5">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
          </span>
          <h3>The inbox could not be loaded</h3>
          <p>{{ error }}</p>
          <button type="button" class="inbox-btn" @click="reload">Try again</button>
        </div>

        <div v-else-if="items.length === 0 && tab === 'open'" class="inbox-state">
          <span class="inbox-state-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.5">
              <polyline points="20 6 9 17 4 12"></polyline>
            </svg>
          </span>
          <h2>{{ checksHealthy ? 'All clear' : 'Nothing is open right now' }}</h2>
          <p v-if="checksHealthy">Nothing needs your attention. LightHouse keeps checking in the background and will list anything that does.</p>
          <p v-else-if="failingChecks.length">
            Nothing is listed, but {{ plural(failingChecks.length, 'check') }} could not run on the last try
            ({{ failingChecks.map((d) => d.name).join(', ') }}), so this is not a guarantee.
          </p>
          <p v-else>Nothing is listed, but the checks have not run yet, so this is not a guarantee. Check back in a moment.</p>
          <ul v-if="detectors.length" class="inbox-checks" aria-label="Checks and when they last ran">
            <li
              v-for="d in detectors"
              :key="d.name"
              class="inbox-chip"
              :class="{ 'is-failing': d.last_error }"
              :title="d.last_error || ''"
            >
              {{ d.name }} · {{ d.last_run ? timeAgo(d.last_run) : 'not run yet' }}{{ d.last_error ? ' · failing' : '' }}
            </li>
          </ul>
        </div>

        <div v-else-if="items.length === 0" class="inbox-state">
          <h3>{{ tab === 'snoozed' ? 'Nothing is snoozed' : 'Nothing has been resolved yet' }}</h3>
          <p v-if="tab === 'snoozed'">Items you snooze wait here and come back when the time is up.</p>
          <p v-else>Items you resolve, and items that fix themselves, are kept here for 30 days.</p>
        </div>

        <template v-else>
          <p v-if="error" class="inbox-meta" role="status">Could not refresh just now; showing what was loaded earlier. {{ error }}</p>
          <div class="inbox-groups">
            <section v-for="group in groups" :key="group.severity" :aria-label="`${group.label} severity`">
              <h2 class="inbox-group-head">
                <span>{{ group.label }}</span>
                <span class="badge badge-dim">{{ group.items.length }}</span>
              </h2>
              <ul class="inbox-list">
                <li v-for="item in group.items" :key="item.id">
                  <InboxItemCard
                    :item="item"
                    :busy="!!busy[item.id]"
                    @ack="ack"
                    @snooze="snooze"
                    @unsnooze="unsnooze"
                    @resolve="resolving = $event"
                    @run-action="openAction"
                  />
                </li>
              </ul>
            </section>
          </div>
          <div v-if="hasMore" class="inbox-more">
            <button type="button" class="inbox-btn" :disabled="loadingMore" @click="loadMore">
              {{ loadingMore ? 'Loading…' : 'Show more' }}
            </button>
          </div>
        </template>
      </div>
    </section>

    <OperationDialog
      v-if="operation"
      :action="operation.action"
      :is-admin="!!sharedState.currentUser?.is_admin"
      @close="operation = null"
      @done="afterOperation"
    />
    <ResolveDialog v-if="resolving" :item="resolving" @close="resolving = null" @confirm="resolveWithNote" />
  </div>
</template>

<script setup>
// The Attention Inbox page: what needs a person right now, grouped by severity.
// Acknowledge, snooze and resolve go to the inbox API; operation actions open a
// dialog that previews them with a dry run before anything changes.
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { plural, timeAgo } from '../_shared/format.js';
import { showToast, sharedState } from '../../utils/sharedState';
import { inboxState, refreshSummary } from './inboxStore.js';
import {
  PAGE_SIZE,
  TABS,
  groupBySeverity,
  listPath,
  openTotal,
  severityCounts,
  snoozeLabel,
  snoozeRequestBody,
} from './inboxHelpers.js';
import InboxItemCard from './InboxItemCard.vue';
import OperationDialog from './OperationDialog.vue';
import ResolveDialog from './ResolveDialog.vue';
import './inbox.css';

const tab = ref('open');
const items = ref([]);
const loading = ref(true);
const loadingMore = ref(false);
const error = ref('');
const hasMore = ref(false);
const busy = reactive({});
const operation = ref(null); // { item, action }
const resolving = ref(null); // item being resolved
const loadedAt = ref(0);
let loadToken = 0;

const groups = computed(() => groupBySeverity(items.value));

const summaryLoaded = computed(() => inboxState.loaded);
const openCount = computed(() => openTotal(inboxState.summary));
const heroStats = computed(() => severityCounts(inboxState.summary).filter((s) => s.severity !== 'info'));
const detectors = computed(() => inboxState.summary?.detectors || []);
const failingChecks = computed(() => detectors.value.filter((d) => d.last_error));
const checksHealthy = computed(() => failingChecks.value.length === 0 && detectors.value.some((d) => d.last_run));

const updatedText = computed(() => (loadedAt.value ? `Updated ${timeAgo(new Date(loadedAt.value))}` : ''));

const load = async ({ silent = false } = {}) => {
  const token = ++loadToken;
  if (!silent) loading.value = true;
  const res = await api(listPath(tab.value));
  if (token !== loadToken) return; // a newer request has taken over
  loading.value = false;
  if (res.ok && Array.isArray(res.data)) {
    items.value = res.data;
    hasMore.value = res.data.length >= PAGE_SIZE;
    error.value = '';
    loadedAt.value = Date.now();
  } else {
    error.value = res.error || 'Something went wrong.';
  }
};

const reload = async () => {
  await Promise.all([load(), refreshSummary()]);
};

const loadMore = async () => {
  const last = items.value[items.value.length - 1];
  if (!last || loadingMore.value) return;
  const token = loadToken;
  loadingMore.value = true;
  const res = await api(listPath(tab.value, last.id));
  loadingMore.value = false;
  // The tab changed or the list was reloaded while this page was on its way.
  if (token !== loadToken) return;
  if (res.ok && Array.isArray(res.data)) {
    const known = new Set(items.value.map((i) => i.id));
    items.value = [...items.value, ...res.data.filter((i) => !known.has(i.id))];
    hasMore.value = res.data.length >= PAGE_SIZE;
  } else {
    showToast('Could not load more', res.error || 'Try again in a moment.', 'error');
  }
};

const selectTab = (id) => {
  if (tab.value === id) return;
  tab.value = id;
  items.value = [];
  hasMore.value = false;
  error.value = '';
  load();
};

const onTabKeydown = (event) => {
  const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
  if (!step) return;
  const index = TABS.findIndex((t) => t.id === tab.value);
  const next = TABS[(index + step + TABS.length) % TABS.length];
  selectTab(next.id);
  document.getElementById(`inbox-tab-${next.id}`)?.focus();
};

// mutate performs one change to one item and then refreshes the list and the
// summary (the sidebar badge), whatever the outcome, so the page never shows a
// state the server has already moved on from.
const mutate = async (item, action, body, doneTitle, doneMessage) => {
  busy[item.id] = true;
  const res = await api(`/api/attention/${item.id}/${action}`, { method: 'POST', body });
  delete busy[item.id];
  if (res.ok) {
    showToast(doneTitle, doneMessage, 'success');
  } else {
    showToast('Could not update the item', res.error, 'error');
  }
  await Promise.all([load({ silent: true }), refreshSummary()]);
  return res.ok;
};

const ack = (item) => mutate(item, 'ack', undefined, 'Acknowledged', `${item.title} stays listed but no longer counts as open.`);

const snooze = (item, optionId) => {
  const body = snoozeRequestBody(optionId);
  if (!body) return;
  return mutate(item, 'snooze', body, 'Snoozed', `${item.title} will come back in ${snoozeLabel(optionId)}.`);
};

const unsnooze = (item) => mutate(item, 'unsnooze', undefined, 'Back in the inbox', item.title);

const resolveWithNote = async (note) => {
  const item = resolving.value;
  resolving.value = null;
  if (item) await mutate(item, 'resolve', note ? { note } : {}, 'Resolved', item.title);
};

const openAction = (item, action) => {
  operation.value = { item, action };
};

const afterOperation = async () => {
  await Promise.all([load({ silent: true }), refreshSummary()]);
};

// The summary refreshes every 30 s while the page is visible; reload the list
// with it so the page follows the system without a manual refresh. Skipped while
// someone is in the middle of something or has paged past the first screen.
watch(
  () => inboxState.lastUpdated,
  () => {
    if (loading.value || operation.value || resolving.value || items.value.length > PAGE_SIZE) return;
    load({ silent: true });
  },
);

onMounted(async () => {
  await Promise.all([load(), inboxState.loaded ? Promise.resolve() : refreshSummary()]);
});

onBeforeUnmount(() => {
  loadToken += 1;
});
</script>

<style scoped>
.inbox-stat-critical :deep(.page-hero-stat-val) { color: var(--error); }
.inbox-stat-high :deep(.page-hero-stat-val) { color: #f97316; }
.inbox-stat-medium :deep(.page-hero-stat-val) { color: var(--warning); }
</style>
