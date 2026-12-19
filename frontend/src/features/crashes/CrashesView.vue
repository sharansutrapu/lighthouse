<template>
  <div class="page-container animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>
          Crashes
          <span class="badge badge-dim cr-count">{{ plural(filtered.length, 'report') }}</span>
        </h1>
        <p class="subtitle">
          Every unexpected container death, captured within a second: what it printed, how much memory it used, what
          changed just before and why it most likely died. Reports are kept after the container is gone.
        </p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-secondary" :disabled="loading" @click="reload">
          {{ loading ? 'Loading…' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="content-wrapper">
      <p v-if="note" class="cr-note" role="note">{{ note }}</p>
      <p v-if="error && reports.length" class="cr-error" role="alert">{{ error }}</p>

      <div class="cr-toolbar">
        <div class="form-group cr-search">
          <label for="cr-container">Container</label>
          <input
            id="cr-container"
            v-model="containerFilter"
            class="form-input"
            type="search"
            placeholder="Filter by name…"
            list="cr-container-names"
            autocomplete="off"
          />
          <datalist id="cr-container-names">
            <option v-for="n in names" :key="n" :value="n" />
          </datalist>
        </div>
        <div class="cr-chips" role="group" aria-label="Filter by reason">
          <button
            v-for="f in REASON_FILTERS"
            :key="f.value"
            type="button"
            class="cr-chip"
            :class="{ active: reason === f.value }"
            :aria-pressed="reason === f.value"
            @click="reason = f.value"
          >
            {{ f.label }}
          </button>
        </div>
        <label class="cr-check"><input v-model="grouped" type="checkbox" /> Group by container</label>
      </div>

      <div v-if="loading && !reports.length" class="cr-state" role="status">Loading crash reports…</div>

      <div v-else-if="error && !reports.length" class="empty-state-card glass-panel text-center" role="alert">
        <h3>Could not load crash reports</h3>
        <p>{{ error }}</p>
        <button type="button" class="btn btn-secondary" @click="reload">Try again</button>
      </div>

      <div v-else-if="!reports.length" class="empty-state-card glass-panel text-center">
        <h3>No crashes recorded</h3>
        <p>
          When a container dies unexpectedly (out of memory, a non-zero exit, or stopped while unhealthy) a report
          appears here. Planned stops, restarts and clean exits are not reported.
        </p>
      </div>

      <div v-else-if="!filtered.length" class="empty-state-card glass-panel text-center">
        <h3>No reports match</h3>
        <p>
          Nothing among the {{ plural(reports.length, 'loaded report') }} matches these filters.
          <template v-if="hasMore">Older reports are not loaded yet.</template>
        </p>
        <button v-if="hasMore" type="button" class="btn btn-secondary" :disabled="loadingMore" @click="loadMore">
          Load older reports
        </button>
      </div>

      <template v-else>
        <div v-if="!grouped" class="glass-panel cr-table-wrap">
          <table class="cr-table">
            <thead>
              <tr>
                <th scope="col">When</th>
                <th scope="col">Container</th>
                <th scope="col">What happened</th>
                <th scope="col">Ran for</th>
                <th scope="col"><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in filtered" :key="r.id">
                <td :title="fullTime(r.created_at)">{{ relative(r.created_at) }}</td>
                <td>
                  <router-link :to="`/crashes/${r.id}`" class="cr-link">{{ r.container_name }}</router-link>
                  <div class="cr-sub">{{ r.image }}</div>
                </td>
                <td>
                  <span class="badge" :class="severityBadge(r)">{{ reasonLabel(r.reason) }}</span>
                  <span class="cr-exit">{{ exitLabel(r) }}</span>
                  <span v-if="loopBadge(r)" class="badge" :class="severityClass(loopBadge(r).level)">
                    {{ loopBadge(r).text }}
                  </span>
                  <span
                    v-if="r.changed_since_last_run"
                    class="badge badge-warning"
                    title="The configuration or image changed since the previous crash"
                  >
                    changed
                  </span>
                  <div class="cr-sub">{{ r.title }}</div>
                </td>
                <td>{{ formatUptime(r.uptime_seconds) }}</td>
                <td>
                  <router-link
                    :to="`/crashes/${r.id}`"
                    class="btn btn-secondary btn-sm"
                    :aria-label="`Open crash report ${r.id} for ${r.container_name}`"
                  >
                    Open
                  </router-link>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-else class="cr-groups">
          <section v-for="g in groups" :key="g.key" class="glass-panel cr-group">
            <header class="cr-group-head">
              <h2 class="cr-group-title">
                <router-link :to="`/crashes/${g.latest.id}`" class="cr-link">{{ g.name }}</router-link>
              </h2>
              <span class="badge" :class="severityClass(g.severity)">{{ plural(g.count, 'crash', 'crashes') }}</span>
              <span class="cr-sub">latest {{ relative(g.latest.created_at) }}</span>
            </header>
            <ul class="cr-group-list">
              <li v-for="r in g.reports.slice(0, 5)" :key="r.id">
                <router-link :to="`/crashes/${r.id}`" class="cr-link">{{ relative(r.created_at) }}</router-link>
                <span class="badge" :class="severityBadge(r)">{{ reasonLabel(r.reason) }}</span>
                <span class="cr-exit">{{ exitLabel(r) }}</span>
                <span class="cr-sub">{{ r.title }}</span>
              </li>
            </ul>
            <p v-if="g.count > 5" class="cr-sub">and {{ g.count - 5 }} older</p>
          </section>
        </div>

        <p v-if="hasMore && filtersActive" class="cr-sub cr-hint">
          Filters apply to the reports loaded so far; load older reports to search further back.
        </p>
        <div v-if="hasMore" class="cr-more">
          <button type="button" class="btn btn-secondary" :disabled="loadingMore" @click="loadMore">
            {{ loadingMore ? 'Loading…' : 'Load older reports' }}
          </button>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { plural, severityClass } from '../_shared/format.js';
import {
  REASON_FILTERS,
  reasonLabel,
  severityBadge,
  exitLabel,
  loopBadge,
  formatUptime,
  filterReports,
  groupByContainer,
  containerNames,
  mergeReports,
  buildQuery,
  scopeNote,
  relativeTime,
} from './crashes.js';

const PAGE_SIZE = 50;

const reports = ref([]);
const hasMore = ref(false);
const nextBefore = ref(0);
const scope = ref(null);
const loading = ref(true);
const loadingMore = ref(false);
const error = ref('');
const containerFilter = ref('');
const reason = ref('all');
const grouped = ref(false);
const now = ref(Date.now());
let clock = null;

const filtered = computed(() => filterReports(reports.value, { container: containerFilter.value, reason: reason.value }));
const groups = computed(() => groupByContainer(filtered.value));
const names = computed(() => containerNames(reports.value));
const note = computed(() => scopeNote(scope.value));
const filtersActive = computed(() => containerFilter.value.trim() !== '' || reason.value !== 'all');

const relative = (value) => relativeTime(value, now.value);
const fullTime = (value) => (value ? new Date(value).toLocaleString() : '');

const applyPage = (data, append) => {
  const page = Array.isArray(data?.reports) ? data.reports : [];
  reports.value = append ? mergeReports(reports.value, page) : mergeReports([], page);
  hasMore.value = !!data?.has_more;
  nextBefore.value = data?.next_before_id || 0;
  scope.value = data?.scope || null;
};

// generation invalidates in-flight requests: a refresh supersedes a pending
// "load older", and a response that arrives after unmount is dropped.
let generation = 0;

const reload = async () => {
  const mine = ++generation;
  loading.value = true;
  loadingMore.value = false;
  error.value = '';
  const res = await api(`/api/crashes${buildQuery({ limit: PAGE_SIZE })}`);
  if (mine !== generation) return;
  loading.value = false;
  if (res.ok) {
    applyPage(res.data, false);
  } else {
    error.value = res.error;
  }
};

const loadMore = async () => {
  if (!hasMore.value || loadingMore.value || loading.value) return;
  const mine = generation;
  loadingMore.value = true;
  error.value = '';
  const res = await api(`/api/crashes${buildQuery({ limit: PAGE_SIZE, beforeId: nextBefore.value })}`);
  if (mine !== generation) return;
  loadingMore.value = false;
  if (res.ok) {
    applyPage(res.data, true);
  } else {
    error.value = res.error;
  }
};

onMounted(() => {
  reload();
  clock = setInterval(() => {
    now.value = Date.now();
  }, 30000);
});
onBeforeUnmount(() => {
  clearInterval(clock);
  generation += 1;
});
</script>

<style scoped>
.page-container { padding: 1.5rem; }
.glass-panel {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg, 16px);
}
.btn-secondary {
  background: var(--bg-subtle);
  border-color: var(--border);
  color: var(--text-main);
  text-decoration: none;
}
.btn-secondary:hover:not(:disabled) { border-color: var(--border-active); }
.btn-sm { padding: 0.3rem 0.75rem; font-size: 0.78rem; }
.form-input {
  width: 100%;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  border-radius: var(--radius-md, 12px);
  color: var(--text-main);
  padding: 0.5rem 0.75rem;
  font-size: 0.85rem;
}
.form-input:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.form-group label { display: block; font-size: 0.75rem; color: var(--text-mute); margin-bottom: 0.25rem; }
.empty-state-card { padding: 2rem; margin-top: 1rem; }
.text-center { text-align: center; }
.empty-state-card h3 { margin: 0 0 0.5rem; }
.empty-state-card p { color: var(--text-dim); margin: 0 auto 1rem; max-width: 60ch; }

.cr-count { font-size: 0.8rem; margin-left: 0.5rem; vertical-align: middle; }
.cr-note {
  background: var(--accent-soft);
  border: 1px solid var(--border-active);
  border-radius: var(--radius-md, 12px);
  color: var(--text-main);
  padding: 0.6rem 0.9rem;
  font-size: 0.82rem;
  margin: 0 0 1rem;
}
.cr-toolbar { display: flex; gap: 1rem; align-items: flex-end; flex-wrap: wrap; margin-bottom: 1rem; }
.cr-search { min-width: 220px; max-width: 320px; flex: 1; }
.cr-chips { display: flex; gap: 0.5rem; flex-wrap: wrap; }
.cr-chip {
  border: 1px solid var(--border);
  background: var(--bg-subtle);
  color: var(--text-dim);
  border-radius: 999px;
  padding: 0.3rem 0.85rem;
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
}
.cr-chip:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.cr-chip.active { background: var(--accent-soft); color: var(--accent); border-color: var(--border-active); }
.cr-check { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.82rem; color: var(--text-dim); }
.cr-state { color: var(--text-mute); padding: 2rem; text-align: center; }

.cr-table-wrap { padding: 0.5rem 1rem; overflow-x: auto; }
.cr-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
.cr-table th { text-align: left; color: var(--text-mute); font-weight: 600; padding: 0.6rem 0.5rem; }
.cr-table td { padding: 0.7rem 0.5rem; border-top: 1px solid var(--border-subtle); vertical-align: top; }
.cr-link { color: var(--accent); font-weight: 600; text-decoration: none; }
.cr-link:hover { text-decoration: underline; }
.cr-link:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }
.cr-sub { color: var(--text-mute); font-size: 0.75rem; margin-top: 0.2rem; word-break: break-word; }
.cr-exit { color: var(--text-dim); font-size: 0.8rem; margin: 0 0.4rem; }
.cr-hint { margin: 0.75rem 0 0; }
.cr-error { color: var(--error); font-size: 0.85rem; margin: 0 0 1rem; }
.cr-more { text-align: center; margin: 1rem 0; }

.cr-groups { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(340px, 100%), 1fr)); gap: 1rem; }
.cr-group { padding: 1rem 1.1rem; }
.cr-group-head { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; margin-bottom: 0.5rem; }
.cr-group-title { margin: 0; font-size: 1.05rem; }
.cr-group-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.45rem; font-size: 0.82rem; }

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
</style>
