<template>
  <div class="page-container animate-fade-in">
    <router-link to="/crashes" class="cr-back">← All crashes</router-link>

    <div v-if="loading" class="cr-state" role="status">Loading crash report…</div>

    <div v-else-if="notFound" class="empty-state-card glass-panel text-center" role="alert">
      <h3>Crash report not found</h3>
      <p>It may have been deleted, pruned by the retention limits, or belong to a container you cannot see.</p>
      <router-link to="/crashes" class="btn btn-secondary">Back to crash reports</router-link>
    </div>

    <div v-else-if="error" class="empty-state-card glass-panel text-center" role="alert">
      <h3>Could not load the crash report</h3>
      <p>{{ error }}</p>
      <button type="button" class="btn btn-secondary" @click="load">Try again</button>
    </div>

    <template v-else-if="report">
      <header class="page-header glass cr-head">
        <div class="header-left">
          <h1>
            {{ report.container_name }}
            <span class="badge" :class="severityBadge(report)">{{ reasonLabel(report.reason) }}</span>
            <span v-if="loop" class="badge" :class="severityClass(loop.level)">{{ loop.text }}</span>
          </h1>
          <p class="subtitle">
            {{ exitLabel(report) }} · {{ relative(report.created_at) }} ·
            <span :title="fullTime(report.created_at)">{{ fullTime(report.created_at) }}</span>
          </p>
          <p class="cr-sub">
            {{ report.image }}
            <template v-if="report.node_id"> · node {{ report.node_id }}</template>
            <template v-if="report.project"> · project {{ report.project }}</template>
          </p>
        </div>
        <div class="header-actions cr-actions">
          <router-link v-if="target" :to="`/containers/${target}`" class="btn btn-secondary">Open container</router-link>
          <button v-if="canRestart" type="button" class="btn btn-primary" :disabled="restart.busy" @click="startRestart">
            Restart…
          </button>
          <button v-if="isAdmin" type="button" class="btn btn-secondary cr-danger" @click="askDelete = !askDelete">
            Delete report
          </button>
        </div>
      </header>

      <section v-if="restart.open" class="glass-panel cr-section cr-confirm" role="region" aria-label="Restart confirmation">
        <h2>Restart {{ report.container_name }}?</h2>
        <p v-if="restart.busy && !restart.plan && !restart.error" class="cr-sub" role="status">Checking what would happen…</p>
        <p v-if="restart.plan" class="cr-plan">{{ restart.plan }}</p>
        <ul v-if="restart.findings.length" class="cr-findings">
          <li v-for="(f, i) in restart.findings" :key="i">
            <span class="badge" :class="severityClass(f.severity)">{{ f.severity }}</span> {{ f.message }}
          </li>
        </ul>
        <p v-if="restart.error" class="cr-error" role="alert">{{ restart.error }}</p>
        <div class="cr-row">
          <button
            type="button"
            class="btn btn-primary"
            :disabled="restart.busy || restart.status !== 'dry_run' || !!restart.error"
            @click="confirmRestart"
          >
            {{ restart.busy ? 'Working…' : 'Confirm restart' }}
          </button>
          <button type="button" class="btn btn-secondary" :disabled="restart.busy" @click="restart.open = false">Cancel</button>
        </div>
      </section>

      <section v-if="askDelete" class="glass-panel cr-section cr-confirm" role="region" aria-label="Delete confirmation">
        <h2>Delete this report?</h2>
        <p class="cr-sub">The report, its logs and its samples are removed for everyone. This cannot be undone.</p>
        <p v-if="deleteError" class="cr-error" role="alert">{{ deleteError }}</p>
        <div class="cr-row">
          <button type="button" class="btn btn-primary cr-danger-solid" :disabled="deleting" @click="removeReport">
            {{ deleting ? 'Deleting…' : 'Delete report' }}
          </button>
          <button type="button" class="btn btn-secondary" :disabled="deleting" @click="askDelete = false">Cancel</button>
        </div>
      </section>

      <section class="glass-panel cr-section cr-explain" aria-labelledby="cr-explain-h">
        <h2 id="cr-explain-h">{{ explanation.title || 'What happened' }}</h2>
        <p class="cr-summary">{{ explanation.summary }}</p>
        <template v-if="explanation.steps.length">
          <h3>What to try next</h3>
          <ol class="cr-steps">
            <li v-for="(s, i) in explanation.steps" :key="i">{{ s }}</li>
          </ol>
        </template>
        <p v-if="change" class="cr-warn" role="note">{{ change }}</p>
      </section>

      <div class="cr-grid">
        <section class="glass-panel cr-section" aria-labelledby="cr-facts-h">
          <h2 id="cr-facts-h">Facts</h2>
          <dl class="cr-facts">
            <div><dt>Reason</dt><dd>{{ reasonLabel(report.reason) }}</dd></div>
            <div><dt>Exit</dt><dd>{{ exitLabel(report) }}</dd></div>
            <div><dt>Ran for</dt><dd>{{ formatUptime(report.uptime_seconds) }}</dd></div>
            <div><dt>Restart count</dt><dd>{{ report.restart_count }}</dd></div>
            <div>
              <dt>Memory at death</dt>
              <dd>{{ memory.text }}<span v-if="memory.percent !== null"> ({{ memory.percent }}%)</span></dd>
            </div>
            <div><dt>CPU at death</dt><dd>{{ report.last_cpu ? `${report.last_cpu.toFixed(1)}%` : '—' }}</dd></div>
            <div v-if="report.image_id"><dt>Image id</dt><dd class="cr-mono">{{ shortId(report.image_id) }}</dd></div>
            <div v-if="report.container_id"><dt>Container id</dt><dd class="cr-mono">{{ shortId(report.container_id) }}</dd></div>
            <div v-if="report.config_hash"><dt>Config hash</dt><dd class="cr-mono">{{ shortId(report.config_hash) }}</dd></div>
            <div v-if="report.docker_error"><dt>Docker error</dt><dd class="cr-mono">{{ report.docker_error }}</dd></div>
          </dl>
        </section>

        <section class="glass-panel cr-section" aria-labelledby="cr-timeline-h">
          <h2 id="cr-timeline-h">Timeline</h2>
          <ol class="cr-timeline">
            <li v-for="step in steps" :key="step.key">
              <span class="cr-dot" :class="`dot-${step.key}`" aria-hidden="true"></span>
              <div>
                <strong>{{ step.label }}</strong>
                <span v-if="step.at" class="cr-sub" :title="fullTime(step.at)"> · {{ fullTime(step.at) }}</span>
                <div v-if="step.detail" class="cr-sub">{{ step.detail }}</div>
              </div>
            </li>
          </ol>
        </section>
      </div>

      <section class="glass-panel cr-section" aria-labelledby="cr-res-h">
        <h2 id="cr-res-h">Resources before the crash</h2>
        <p v-if="!samples.length" class="cr-empty">No resource samples were available for this container.</p>
        <div v-else class="cr-charts">
          <figure class="cr-chart">
            <figcaption>
              CPU <span class="cr-sub">{{ cpuSpark.min.toFixed(1) }}–{{ cpuSpark.max.toFixed(1) }}%, last {{ cpuSpark.last.toFixed(1) }}%</span>
            </figcaption>
            <svg
              :viewBox="`0 0 ${CHART_W} ${CHART_H}`"
              preserveAspectRatio="none"
              role="img"
              :aria-label="`CPU over the last minutes: from ${cpuSpark.min.toFixed(1)} to ${cpuSpark.max.toFixed(1)} percent, last ${cpuSpark.last.toFixed(1)} percent`"
            >
              <polyline :points="cpuSpark.points" class="cr-line cpu" fill="none" />
            </svg>
          </figure>
          <figure class="cr-chart">
            <figcaption>
              Memory
              <span class="cr-sub">
                {{ formatBytes(memSpark.min) }}–{{ formatBytes(memSpark.max) }}<template v-if="report.memory_limit">, limit {{ formatBytes(report.memory_limit) }}</template>
              </span>
            </figcaption>
            <svg
              :viewBox="`0 0 ${CHART_W} ${CHART_H}`"
              preserveAspectRatio="none"
              role="img"
              :aria-label="`Memory over the last minutes: from ${formatBytes(memSpark.min)} to ${formatBytes(memSpark.max)}${report.memory_limit ? ', limit ' + formatBytes(report.memory_limit) : ''}`"
            >
              <line v-if="memSpark.limitY !== null" x1="0" :x2="CHART_W" :y1="memSpark.limitY" :y2="memSpark.limitY" class="cr-limit" />
              <polyline :points="memSpark.points" class="cr-line mem" fill="none" />
            </svg>
          </figure>
        </div>
      </section>

      <section class="glass-panel cr-section" aria-labelledby="cr-changes-h">
        <h2 id="cr-changes-h">What changed in the 30 minutes before</h2>
        <p v-if="!changes.length" class="cr-empty">
          LightHouse recorded no actions on this container or its stack in that time.
        </p>
        <ul v-else class="cr-changes">
          <li v-for="(c, i) in changes" :key="i">
            <span class="badge badge-dim">{{ changeKindLabel(c.kind) }}</span>
            <strong>{{ c.action }}</strong>
            <span v-if="c.status" class="cr-sub">{{ c.status }}</span>
            <span v-if="c.actor" class="cr-sub">by {{ c.actor }}</span>
            <span class="cr-sub" :title="fullTime(c.time)">{{ minutesBefore(c.time) }}</span>
            <div class="cr-sub">{{ c.summary }}</div>
          </li>
        </ul>
      </section>

      <section v-if="report.health" class="glass-panel cr-section" aria-labelledby="cr-health-h">
        <h2 id="cr-health-h">Health check</h2>
        <p class="cr-sub">{{ healthSummary(report.health) }}</p>
        <p v-if="!healthLog.length" class="cr-empty">No health check runs were recorded.</p>
        <ul v-else class="cr-changes">
          <li v-for="(h, i) in healthLog" :key="i">
            <span class="badge" :class="h.exit_code === 0 ? 'badge-success' : 'badge-error'">exit {{ h.exit_code }}</span>
            <span class="cr-sub" :title="fullTime(h.end)">{{ relative(h.end) }}</span>
            <pre class="cr-health-out">{{ h.output || '(no output)' }}</pre>
          </li>
        </ul>
      </section>

      <section class="glass-panel cr-section" aria-labelledby="cr-logs-h">
        <div class="cr-section-head">
          <h2 id="cr-logs-h">Last log lines</h2>
          <span v-if="report.logs" class="cr-sub">{{ plural(lineCount, 'line') }}, secrets redacted</span>
          <button type="button" class="btn btn-secondary btn-sm" :disabled="!report.logs" @click="copyLogs">Copy</button>
        </div>
        <p v-if="logNote" class="cr-warn" role="note">{{ logNote }}</p>
        <pre v-if="report.logs" ref="logEl" class="cr-logs" tabindex="0" aria-label="Captured container logs">{{ report.logs }}</pre>
        <p v-else class="cr-empty">No log output was captured.</p>
      </section>

      <section class="glass-panel cr-section" aria-labelledby="cr-env-h">
        <h2 id="cr-env-h">Environment variables</h2>
        <p class="cr-sub">Only the names are stored; values are never kept.</p>
        <p v-if="!envKeys.length" class="cr-empty">No environment was recorded.</p>
        <ul v-else class="cr-env">
          <li v-for="k in envKeys" :key="k" class="cr-mono">{{ k }}</li>
        </ul>
      </section>
    </template>
  </div>
</template>

<script setup>
import { ref, reactive, computed, watch, onMounted } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api } from '../_shared/api.js';
import { plural, severityClass } from '../_shared/format.js';
import { sharedState, showToast, userCanRestart } from '../../utils/sharedState';
import {
  reasonLabel,
  severityBadge,
  exitLabel,
  loopBadge,
  formatUptime,
  formatBytes,
  memoryUse,
  timeline,
  changeNotice,
  logNotice,
  restartTarget,
  sparkline,
  sampleSeries,
  relativeTime,
  changeKindLabel,
  healthSummary,
} from './crashes.js';

const CHART_W = 240;
const CHART_H = 56;

const route = useRoute();
const router = useRouter();

const report = ref(null);
const loading = ref(true);
const error = ref('');
const notFound = ref(false);
const containers = ref([]);
const logEl = ref(null);

const askDelete = ref(false);
const deleting = ref(false);
const deleteError = ref('');
const restart = reactive({ open: false, busy: false, status: '', plan: '', findings: [], error: '' });

const isAdmin = computed(() => sharedState.currentUser?.is_admin === true);
const loop = computed(() => loopBadge(report.value));
const explanation = computed(() => {
  const e = report.value?.explanation || {};
  return { title: e.title || '', summary: e.summary || '', steps: Array.isArray(e.steps) ? e.steps : [] };
});
const memory = computed(() => memoryUse(report.value));
const steps = computed(() => timeline(report.value));
const change = computed(() => changeNotice(report.value));
const logNote = computed(() => logNotice(report.value));
const samples = computed(() => (Array.isArray(report.value?.samples) ? report.value.samples : []));
const changes = computed(() => (Array.isArray(report.value?.recent_changes) ? report.value.recent_changes : []));
const healthLog = computed(() => (Array.isArray(report.value?.health?.log) ? report.value.health.log : []));
const envKeys = computed(() => (Array.isArray(report.value?.env_keys) ? report.value.env_keys : []));
const lineCount = computed(() => (report.value?.logs || '').split('\n').filter((l) => l !== '').length);
const series = computed(() => sampleSeries(samples.value));
const cpuSpark = computed(() => sparkline(series.value.cpu, { width: CHART_W, height: CHART_H }));
const memSpark = computed(() => sparkline(series.value.memory, { width: CHART_W, height: CHART_H, max: report.value?.memory_limit || 0 }));
const target = computed(() => restartTarget(report.value, containers.value));
const canRestart = computed(() => !!target.value && userCanRestart(sharedState.currentUser));

const relative = (value) => relativeTime(value);
const fullTime = (value) => {
  const date = value ? new Date(value) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : '';
};
const shortId = (id) => String(id || '').replace(/^sha256:/, '').slice(0, 12);
const minutesBefore = (value) => {
  const at = Date.parse(value);
  const died = Date.parse(report.value?.finished_at || report.value?.created_at);
  if (Number.isNaN(at) || Number.isNaN(died)) return '';
  const secs = Math.max(0, Math.round((died - at) / 1000));
  return secs < 90 ? `${secs}s before` : `${Math.round(secs / 60)}m before`;
};

// loadContainers is best effort: without it the page simply offers no "open" or
// "restart" shortcuts.
const loadContainers = async (mine = generation) => {
  const res = await api('/api/containers');
  if (mine !== generation) return;
  containers.value = res.ok && Array.isArray(res.data) ? res.data : [];
};

let generation = 0;

const load = async () => {
  const id = route.params.id;
  if (!id) return;
  const mine = ++generation;
  loading.value = true;
  error.value = '';
  notFound.value = false;
  report.value = null;
  askDelete.value = false;
  deleteError.value = '';
  restart.open = false;
  const res = await api(`/api/crashes/${encodeURIComponent(id)}`);
  if (mine !== generation) return;
  loading.value = false;
  if (res.ok && res.data) {
    report.value = res.data;
    loadContainers(mine);
  } else if (res.status === 404 || res.status === 400) {
    notFound.value = true;
  } else {
    error.value = res.error;
  }
};

// startRestart asks the operations API for a dry run first, so the person sees
// the plan and any policy findings before anything is restarted.
const startRestart = async () => {
  if (restart.busy) return;
  Object.assign(restart, { open: true, busy: true, status: '', plan: '', findings: [], error: '' });
  const res = await api('/api/operations/container.restart/run', {
    method: 'POST',
    body: { params: { container: target.value }, dry_run: true },
  });
  restart.busy = false;
  const run = res.data?.run;
  if (!run) {
    restart.error = res.error || 'The restart could not be checked.';
    return;
  }
  restart.status = run.status;
  restart.plan = res.data.plan || '';
  restart.findings = res.data.findings || [];
  if (run.status !== 'dry_run') restart.error = run.message || 'The restart cannot run.';
};

const confirmRestart = async () => {
  if (restart.busy) return;
  restart.busy = true;
  const res = await api('/api/operations/container.restart/run', {
    method: 'POST',
    body: { params: { container: target.value }, dry_run: false },
  });
  restart.busy = false;
  const run = res.data?.run;
  if (run && run.status === 'succeeded') {
    showToast('Restarted', res.data.result?.message || 'The container was restarted.', 'success');
    restart.open = false;
    loadContainers();
  } else {
    restart.error = run?.message || res.error || 'The restart failed.';
  }
};

const removeReport = async () => {
  if (deleting.value) return;
  deleting.value = true;
  deleteError.value = '';
  const res = await api(`/api/crashes/${encodeURIComponent(route.params.id)}`, { method: 'DELETE' });
  deleting.value = false;
  if (res.ok) {
    showToast('Deleted', 'The crash report was deleted.', 'success');
    router.push('/crashes');
  } else {
    deleteError.value = res.error;
  }
};

// copyLogs uses the async clipboard API and falls back to selecting the text
// (for pages served over plain HTTP, where the clipboard API is unavailable).
const copyLogs = async () => {
  const text = report.value?.logs || '';
  try {
    await navigator.clipboard.writeText(text);
    showToast('Copied', 'The logs were copied to the clipboard.', 'success');
  } catch {
    const el = logEl.value;
    if (el) {
      const range = document.createRange();
      range.selectNodeContents(el);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
    showToast('Press Ctrl+C', 'The logs are selected; copy them with the keyboard.', 'info');
  }
};

watch(() => route.params.id, load);
onMounted(load);
</script>

<style scoped>
.page-container { padding: 1.5rem; }
.cr-back { display: inline-block; margin-bottom: 0.75rem; color: var(--text-dim); text-decoration: none; font-size: 0.85rem; }
.cr-back:hover { color: var(--accent); }
.cr-back:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }
.cr-state { color: var(--text-mute); padding: 2rem; text-align: center; }

.glass-panel {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg, 16px);
}
.btn-primary { background: var(--accent); color: #fff; border-color: var(--accent); }
.btn-primary:hover:not(:disabled) { background: var(--accent-hover, var(--accent)); }
.btn-secondary {
  background: var(--bg-subtle);
  border-color: var(--border);
  color: var(--text-main);
  text-decoration: none;
}
.btn-secondary:hover:not(:disabled) { border-color: var(--border-active); }
.btn-sm { padding: 0.3rem 0.75rem; font-size: 0.78rem; }
.cr-danger { color: var(--error); }
.cr-danger-solid { background: var(--error); border-color: var(--error); }
.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.empty-state-card { padding: 2rem; margin-top: 1rem; }
.text-center { text-align: center; }
.empty-state-card h3 { margin: 0 0 0.5rem; }
.empty-state-card p { color: var(--text-dim); margin: 0 auto 1rem; max-width: 60ch; }

.cr-head h1 { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; }
.cr-actions { display: flex; gap: 0.6rem; flex-wrap: wrap; align-items: center; }
.cr-sub { color: var(--text-mute); font-size: 0.78rem; word-break: break-word; }
.cr-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; word-break: break-all; }
.cr-section { padding: 1.1rem 1.25rem; margin-bottom: 1rem; }
.cr-section h2 { margin: 0 0 0.6rem; font-size: 1.05rem; }
.cr-section h3 { margin: 1rem 0 0.4rem; font-size: 0.9rem; color: var(--text-dim); }
.cr-section-head { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; margin-bottom: 0.5rem; }
.cr-section-head h2 { margin: 0; }
.cr-section-head .btn { margin-left: auto; }
.cr-row { display: flex; gap: 0.6rem; flex-wrap: wrap; margin-top: 0.75rem; }
.cr-empty { color: var(--text-mute); margin: 0.25rem 0; font-size: 0.85rem; }
.cr-error { color: var(--error); font-size: 0.85rem; margin: 0.5rem 0; }
.cr-warn {
  background: rgba(var(--warning-rgb, 245, 158, 11), 0.12);
  border: 1px solid rgba(var(--warning-rgb, 245, 158, 11), 0.35);
  border-radius: var(--radius-md, 12px);
  padding: 0.55rem 0.8rem;
  font-size: 0.82rem;
  margin: 0.75rem 0 0;
}
.cr-confirm { border-color: var(--border-active); }
.cr-plan { margin: 0.25rem 0; }
.cr-findings { list-style: none; margin: 0.5rem 0; padding: 0; font-size: 0.82rem; display: flex; flex-direction: column; gap: 0.3rem; }

.cr-explain { border-left: 4px solid var(--accent); }
.cr-summary { margin: 0; color: var(--text-main); line-height: 1.5; max-width: 80ch; }
.cr-steps { margin: 0; padding-left: 1.25rem; display: flex; flex-direction: column; gap: 0.4rem; line-height: 1.45; max-width: 80ch; }

.cr-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1rem; }
.cr-facts { margin: 0; display: grid; gap: 0.5rem; }
.cr-facts > div { display: flex; justify-content: space-between; gap: 1rem; font-size: 0.85rem; border-bottom: 1px solid var(--border-subtle); padding-bottom: 0.35rem; }
.cr-facts dt { color: var(--text-mute); }
.cr-facts dd { margin: 0; text-align: right; }

.cr-timeline { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.8rem; }
.cr-timeline li { display: flex; gap: 0.75rem; align-items: flex-start; font-size: 0.85rem; }
.cr-dot { width: 10px; height: 10px; border-radius: 50%; margin-top: 0.35rem; background: var(--text-mute); flex: none; }
.dot-started { background: var(--success); }
.dot-died { background: var(--error); }
.dot-uptime { background: var(--accent); }

.cr-charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1.25rem; }
.cr-chart { margin: 0; }
.cr-chart figcaption { font-size: 0.82rem; font-weight: 600; margin-bottom: 0.35rem; display: flex; gap: 0.5rem; align-items: baseline; flex-wrap: wrap; }
.cr-chart svg { width: 100%; height: 72px; background: var(--bg-subtle); border-radius: var(--radius-sm, 8px); }
.cr-line { stroke-width: 2; vector-effect: non-scaling-stroke; }
.cr-line.cpu { stroke: var(--accent); }
.cr-line.mem { stroke: var(--warning); }
.cr-limit { stroke: var(--error); stroke-width: 1; stroke-dasharray: 4 3; vector-effect: non-scaling-stroke; }

.cr-changes { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.7rem; font-size: 0.85rem; }
.cr-changes li { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: baseline; }
.cr-changes li > div { flex-basis: 100%; }
.cr-health-out { flex-basis: 100%; margin: 0; padding: 0.5rem 0.7rem; background: var(--bg-subtle); border-radius: var(--radius-sm, 8px); font-size: 0.78rem; white-space: pre-wrap; word-break: break-word; }

.cr-logs {
  margin: 0;
  max-height: 480px;
  overflow: auto;
  padding: 0.8rem 1rem;
  background: #0d1117;
  color: #d6e2f0;
  border-radius: var(--radius-md, 12px);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.78rem;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}
.cr-logs:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

.cr-env { list-style: none; margin: 0.5rem 0 0; padding: 0; display: flex; flex-wrap: wrap; gap: 0.4rem; }
.cr-env li { background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 999px; padding: 0.2rem 0.7rem; }
</style>
