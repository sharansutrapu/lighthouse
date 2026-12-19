<template>
  <div class="page-container animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>
          Operations
          <span class="badge badge-dim" style="font-size: 0.8rem; margin-left: 0.5rem; vertical-align: middle;">
            {{ plural(operations.length, 'operation') }}
          </span>
        </h1>
        <p class="subtitle">
          Every change goes through one audited path: permissions, preflight checks and policy are evaluated the same
          way whether a person, an automation or an AI agent asks. Use <strong>Dry run</strong> to see what would happen first.
        </p>
      </div>
      <div class="header-actions" style="display: flex; gap: 0.75rem; align-items: center;">
        <button type="button" class="btn btn-secondary" @click="loadAll" :disabled="loading">{{ loading ? 'Refreshing…' : 'Refresh' }}</button>
      </div>
    </div>

    <div class="content-wrapper">
      <div class="ops-toolbar">
        <input v-model="search" type="search" class="form-input" placeholder="Search operations…" aria-label="Search operations" />
        <div class="ops-chips">
          <button
            v-for="cat in categories"
            :key="cat"
            type="button"
            class="ops-chip"
            :class="{ active: category === cat }"
            :aria-pressed="category === cat"
            @click="category = cat"
          >
            {{ cat }}
          </button>
        </div>
      </div>

      <div v-if="error" class="empty-state-card glass-panel text-center" role="alert">
        <h3>Could not load operations</h3>
        <p>{{ error }}</p>
        <button type="button" class="btn btn-secondary" :disabled="loading" @click="loadAll">Retry</button>
      </div>
      <p v-else-if="loading && !operations.length" class="ops-empty" role="status">Loading operations…</p>
      <p v-else-if="!filtered.length" class="ops-empty">{{ operations.length ? 'No operations match your filters.' : 'No operations are available.' }}</p>

      <div v-if="!error" class="ops-grid">
        <div v-for="op in filtered" :key="op.id" class="ops-card glass-panel" :class="{ disabled: !op.can_run }">
          <div class="ops-card-head">
            <div>
              <h3>{{ op.title }}</h3>
              <code class="ops-id">{{ op.id }}</code>
            </div>
            <span class="badge" :class="severityClass(op.risk)">{{ op.risk }} risk</span>
          </div>
          <p class="ops-desc">{{ op.description }}</p>

          <div v-for="p in op.params" :key="p.name" class="form-group">
            <label :for="`${op.id}-${p.name}`">{{ p.label || p.name }}<span v-if="p.required"> *</span></label>
            <select v-if="p.type === 'enum'" :id="`${op.id}-${p.name}`" class="form-input" v-model="forms[op.id][p.name]">
              <option value=""></option>
              <option v-for="e in p.enum" :key="e" :value="e">{{ e }}</option>
            </select>
            <label v-else-if="p.type === 'bool'" class="ops-check">
              <input type="checkbox" :checked="forms[op.id][p.name] === 'true'" @change="forms[op.id][p.name] = $event.target.checked ? 'true' : ''" />
              {{ p.help || 'Enabled' }}
            </label>
            <input
              v-else
              :id="`${op.id}-${p.name}`"
              class="form-input"
              v-model="forms[op.id][p.name]"
              :placeholder="p.help"
              :inputmode="p.type === 'int' ? 'numeric' : undefined"
              autocomplete="off"
            />
          </div>

          <div class="ops-actions">
            <button type="button" class="btn btn-secondary btn-sm" :disabled="!op.can_run || !!busy" @click="run(op, true)">Dry run</button>
            <button type="button" class="btn btn-primary btn-sm" :disabled="!op.can_run || !!busy" @click="run(op, false)">
              {{ busy === op.id ? 'Working…' : 'Run' }}
            </button>
            <span v-if="!op.can_run" class="ops-hint">Not permitted for your account</span>
          </div>

          <div v-if="results[op.id]" class="ops-result" :class="results[op.id].status" role="status">
            <div class="ops-result-head">
              <span class="badge" :class="severityClass(results[op.id].status)">{{ results[op.id].status.replace('_', ' ') }}</span>
              <span class="ops-result-msg">{{ results[op.id].message }}</span>
            </div>
            <ul v-if="results[op.id].findings.length" class="ops-findings">
              <li v-for="(f, i) in results[op.id].findings" :key="i">
                <span class="badge" :class="severityClass(f.severity)">{{ f.severity }}</span> {{ f.message }}
              </li>
            </ul>
            <FeatureSlot name="operation-result" :context="{ explanation: results[op.id].explanation }" />
            <button
              v-if="results[op.id].canForce"
              type="button"
              class="btn btn-secondary btn-sm"
              :disabled="!!busy"
              @click="run(op, false, true)"
            >
              Override and run
            </button>
          </div>
        </div>
      </div>

      <h2 class="ops-section">Recent runs</h2>
      <div class="glass-panel ops-runs">
        <table v-if="runs.length">
          <thead>
            <tr><th>When</th><th>Operation</th><th>Target</th><th>By</th><th>Status</th><th>Took</th></tr>
          </thead>
          <tbody>
            <tr v-for="r in runs" :key="r.id" :title="r.message">
              <td>{{ timeAgo(r.started_at) }}</td>
              <td><code>{{ r.op_id }}</code><span v-if="r.dry_run" class="badge badge-dim" style="margin-left: 0.4rem;">dry run</span></td>
              <td>{{ r.resource }}</td>
              <td>{{ r.actor_name }}<span v-if="r.actor_kind !== 'user'" class="ops-via"> ({{ r.actor_kind }})</span></td>
              <td><span class="badge" :class="severityClass(r.status)">{{ (r.status || '').replace('_', ' ') }}</span></td>
              <td>{{ formatDuration(r.duration_ms) }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else class="ops-empty">Nothing has been run yet.</p>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onUnmounted } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo, formatDuration, severityClass, plural } from '../_shared/format.js';
import { showToast } from '../../utils/sharedState';
import { confirmDialog } from '../../components/ui/useConfirm.js';
import FeatureSlot from '../FeatureSlot.vue';

const operations = ref([]);
const runs = ref([]);
const loading = ref(true);
const error = ref('');
const search = ref('');
const category = ref('all');
const busy = ref('');
const forms = reactive({});
const results = reactive({});
let controller = null;

const categories = computed(() => ['all', ...new Set(operations.value.map((o) => o.category))]);
const filtered = computed(() => {
  const q = search.value.trim().toLowerCase();
  return operations.value.filter(
    (o) =>
      (category.value === 'all' || o.category === category.value) &&
      (!q || `${o.title} ${o.id} ${o.description}`.toLowerCase().includes(q)),
  );
});

const loadAll = async () => {
  controller?.abort();
  const mine = (controller = new AbortController());
  loading.value = true;
  error.value = '';
  const [ops, history] = await Promise.all([
    api('/api/operations', { signal: mine.signal }),
    api('/api/operations/runs?limit=25', { signal: mine.signal }),
  ]);
  if (mine !== controller) return;
  if (ops.ok) {
    operations.value = ops.data || [];
    for (const op of operations.value) {
      if (!forms[op.id]) forms[op.id] = Object.fromEntries((op.params || []).map((p) => [p.name, '']));
    }
  } else {
    error.value = ops.error || 'The operations catalog could not be loaded.';
  }
  if (history.ok) runs.value = history.data || [];
  loading.value = false;
};

// run executes (or dry-runs) one operation and renders the full outcome,
// including preflight findings and, for admins, an override path for blocks
// that policy marked overridable. High-risk runs and overrides ask first.
const run = async (op, dryRun, force = false) => {
  if (busy.value) return;
  const params = Object.fromEntries(Object.entries(forms[op.id]).filter(([, v]) => v !== ''));
  if (!dryRun) {
    const missing = (op.params || []).filter((p) => p.required && p.type !== 'bool' && !(p.name in params)).map((p) => p.label || p.name);
    if (missing.length) {
      results[op.id] = { status: 'failed', message: `Fill in: ${missing.join(', ')}.`, findings: [], canForce: false, explanation: null };
      return;
    }
    if (force || op.risk === 'high') {
      const ok = await confirmDialog({
        title: force ? 'Override and run?' : `Run ${op.title}?`,
        message: force
          ? `${op.title} was blocked by a preflight check. Running it anyway is audited.`
          : `${op.title} is a high-risk operation. Consider a dry run first.`,
        confirmText: force ? 'Override and run' : 'Run',
        variant: 'danger',
      });
      if (!ok || busy.value) return;
    }
  }
  busy.value = op.id;
  const res = await api(`/api/operations/${encodeURIComponent(op.id)}/run`, { method: 'POST', body: { params, dry_run: dryRun, force } });
  busy.value = '';

  const report = res.data && res.data.run ? res.data : null;
  if (report) {
    results[op.id] = {
      status: report.run.status,
      message: report.plan || report.run.message || report.result?.message || '',
      findings: report.findings || [],
      canForce: report.run.status === 'blocked' && (report.findings || []).some((f) => f.overridable),
      explanation: report.explanation || null,
    };
    if (!dryRun && report.run.status === 'succeeded') showToast('Done', report.result?.message || op.title, 'success');
  } else {
    results[op.id] = { status: 'failed', message: res.error || 'Request failed', findings: [], canForce: false, explanation: null };
  }
  const history = await api('/api/operations/runs?limit=25');
  if (history.ok) runs.value = history.data || [];
};

onMounted(loadAll);
onUnmounted(() => controller?.abort());
</script>

<style scoped>
.ops-toolbar { display: flex; gap: 1rem; align-items: center; flex-wrap: wrap; margin-bottom: 1rem; }
.ops-toolbar .form-input { max-width: 320px; }
.ops-chips { display: flex; gap: 0.5rem; flex-wrap: wrap; }
.ops-chip {
  border: 1px solid var(--border);
  background: var(--bg-subtle);
  color: var(--text-dim);
  border-radius: 999px;
  padding: 0.3rem 0.85rem;
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
  text-transform: capitalize;
}
.ops-chip.active { background: var(--accent-soft); color: var(--accent); border-color: var(--border-active); }
.ops-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 1rem; }
.ops-card { padding: 1.1rem; display: flex; flex-direction: column; gap: 0.6rem; }
.ops-card.disabled { opacity: 0.6; }
.ops-card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 0.5rem; }
.ops-card-head h3 { margin: 0; font-size: 1rem; }
.ops-id { color: var(--text-mute); font-size: 0.75rem; }
.ops-desc { color: var(--text-dim); font-size: 0.85rem; margin: 0; }
.ops-actions { display: flex; gap: 0.5rem; align-items: center; margin-top: 0.25rem; }
.ops-hint { color: var(--text-mute); font-size: 0.75rem; }
.ops-check { display: flex; gap: 0.5rem; align-items: center; font-size: 0.85rem; }
.ops-result { border-top: 1px solid var(--border); padding-top: 0.6rem; display: flex; flex-direction: column; gap: 0.4rem; }
.ops-result-head { display: flex; gap: 0.5rem; align-items: center; }
.ops-result-msg { font-size: 0.85rem; color: var(--text-main); }
.ops-findings { list-style: none; padding: 0; margin: 0; font-size: 0.8rem; display: flex; flex-direction: column; gap: 0.3rem; }
.ops-section { margin: 1.75rem 0 0.75rem; font-size: 1.1rem; }
.ops-runs { padding: 0.5rem 1rem; overflow-x: auto; }
.ops-runs table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
.ops-runs th { text-align: left; color: var(--text-mute); font-weight: 600; padding: 0.5rem; }
.ops-runs td { padding: 0.5rem; border-top: 1px solid var(--border-subtle); }
.ops-via { color: var(--text-mute); }
.ops-empty { color: var(--text-mute); padding: 1rem; }
</style>
