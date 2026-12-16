<template>
  <Teleport to="body">
    <Transition name="fade">
      <div v-if="open" class="modal-overlay" @click.self="$emit('close')">
        <div
          ref="dialogRef"
          class="modal-content shadow-2xl supply-modal"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="titleId"
          tabindex="-1"
          @keydown.esc.stop="$emit('close')"
          @keydown="trapFocus"
        >
          <div class="modal-header">
            <h3 :id="titleId">Scan history</h3>
            <code class="supply-image">{{ image }}</code>
          </div>

          <div v-if="loading" class="supply-state" role="status">Loading history…</div>
          <div v-else-if="error" class="supply-state supply-error" role="alert">{{ error }}</div>
          <div v-else-if="!scans.length" class="supply-state">No scans have been stored for this image yet.</div>

          <template v-else>
            <p class="supply-hint">
              Pick two scans to compare. The older one is the baseline, so <span class="hint-new">+ new</span> findings
              appeared since and <span class="hint-fixed">− fixed</span> ones are gone.
            </p>
            <div class="supply-table-wrap">
              <table class="supply-table" aria-label="Scan history">
                <thead>
                  <tr>
                    <th scope="col">Compare</th>
                    <th scope="col">Scanned</th>
                    <th scope="col">Image digest</th>
                    <th scope="col">Findings</th>
                    <th scope="col">Database</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="s in scans" :key="s.id">
                    <td>
                      <input
                        type="checkbox"
                        :checked="picked.includes(s.id)"
                        :disabled="s.status === 'error'"
                        :aria-label="`Compare the scan from ${new Date(s.created_at).toLocaleString()}`"
                        @change="togglePick(s.id)"
                      />
                    </td>
                    <td>{{ new Date(s.created_at).toLocaleString() }}</td>
                    <td class="mono" :title="s.image_digest">{{ formatDigest(s.image_digest) || 'unknown' }}</td>
                    <td>
                      <span v-if="s.status === 'error'" class="badge badge-error" :title="s.error">Failed</span>
                      <template v-else>
                        <span v-if="s.counts.critical" class="sev-badge critical">{{ s.counts.critical }} Critical</span>
                        <span v-if="s.counts.high" class="sev-badge high">{{ s.counts.high }} High</span>
                        <span v-if="s.counts.medium" class="sev-badge medium">{{ s.counts.medium }} Med</span>
                        <span v-if="s.counts.low" class="sev-badge low">{{ s.counts.low }} Low</span>
                        <span v-if="!s.counts.total" class="sev-badge success">None</span>
                        <span v-if="s.suppressed_count" class="supply-muted"> ({{ s.suppressed_count }} suppressed)</span>
                      </template>
                    </td>
                    <td>{{ s.db_updated_at ? timeAgo(s.db_updated_at) : '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="supply-actions">
              <button class="page-btn primary sm" :disabled="picked.length !== 2 || diffLoading" @click="compare">
                {{ diffLoading ? 'Comparing…' : 'Compare selected' }}
              </button>
              <span v-if="picked.length !== 2" class="supply-muted">Select two successful scans.</span>
            </div>

            <div v-if="diffError" class="supply-state supply-error" role="alert">{{ diffError }}</div>
            <section v-if="diff" class="supply-diff" aria-live="polite">
              <h4>
                {{ summarizeDiff(diff) }}
                <span v-if="diff.digest_changed" class="badge badge-warning" title="The image content changed between these scans">image changed</span>
              </h4>
              <label class="supply-check">
                <input type="checkbox" v-model="showUnchanged" /> Show unchanged findings ({{ counts.unchanged }})
              </label>
              <p v-if="!rows.length" class="supply-muted">
                {{ diffIsEmpty(diff) ? 'No findings were added or fixed between these scans.' : 'Nothing to list.' }}
              </p>
              <ul v-else class="diff-list">
                <li v-for="r in rows" :key="r.key" :class="r.cls">
                  <span class="diff-sign" :aria-label="diffLabel(r.kind)">{{ r.sign }}</span>
                  <span class="vuln-badge" :class="r.severity.toLowerCase()">{{ r.severity }}</span>
                  <a v-if="r.url" :href="r.url" target="_blank" rel="noopener noreferrer" class="vuln-id">{{ r.id }}</a>
                  <span v-else class="vuln-id plain">{{ r.id }}</span>
                  <span class="vuln-pkg">{{ r.pkg }} {{ r.installed }}</span>
                  <span v-if="r.fixed" class="supply-muted">fix: {{ r.fixed }}</span>
                  <span v-if="r.kev" class="badge badge-error" title="Listed by CISA as exploited in the wild">KEV</span>
                  <span v-if="r.priority !== null" class="prio" :class="priorityStyle(r.priority).cssClass" :title="`Priority ${r.priority}/100`">{{ priorityStyle(r.priority).label }}</span>
                </li>
              </ul>
              <p v-if="diff.new_truncated || diff.fixed_truncated" class="supply-muted">The list is shortened; download the report for everything.</p>
            </section>
          </template>

          <div class="modal-actions" style="margin-top: 1.25rem;">
            <button class="modal-btn cancel" @click="$emit('close')">Close</button>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<script setup>
// Per-image scan history with a diff view: which findings are new and which
// were fixed between two stored scans.
import { ref, computed, watch } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import {
  formatDigest, pickDefaultPair, toggleComparePick, summarizeDiff, diffRows, diffCounts, diffIsEmpty, diffLabel, priorityStyle,
} from './scanLogic.js';
import { useModalFocus } from './useModalFocus.js';

const props = defineProps({
  open: { type: Boolean, default: false },
  image: { type: String, default: '' },
});
defineEmits(['close']);

const titleId = `supply-history-${Math.random().toString(36).slice(2, 8)}`;
const dialogRef = ref(null);
const { trapFocus } = useModalFocus(() => props.open, dialogRef);
const loading = ref(false);
const error = ref('');
const scans = ref([]);
const picked = ref([]);
const diff = ref(null);
const diffLoading = ref(false);
const diffError = ref('');
const showUnchanged = ref(false);

const rows = computed(() => diffRows(diff.value, { showUnchanged: showUnchanged.value }));
const counts = computed(() => diffCounts(diff.value));

const reset = () => {
  scans.value = [];
  picked.value = [];
  diff.value = null;
  diffLoading.value = false;
  diffError.value = '';
  showUnchanged.value = false;
  error.value = '';
};

// Responses that arrive after a newer request started are dropped, so quickly
// reopening the modal for another image never shows the previous one's data.
let loadSeq = 0;
let diffSeq = 0;

const compare = async () => {
  if (picked.value.length !== 2) return;
  const [from, to] = picked.value;
  const seq = ++diffSeq;
  diffLoading.value = true;
  diffError.value = '';
  const res = await api(`/api/scans/diff?image=${encodeURIComponent(props.image)}&from=${from}&to=${to}`);
  if (seq !== diffSeq) return;
  diffLoading.value = false;
  if (res.ok) {
    diff.value = res.data;
  } else {
    diff.value = null;
    diffError.value = res.error;
  }
};

const load = async () => {
  reset();
  const seq = ++loadSeq;
  diffSeq++;
  loading.value = true;
  const res = await api(`/api/scans/history?image=${encodeURIComponent(props.image)}&limit=30`);
  if (seq !== loadSeq) return;
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  scans.value = res.data?.scans ?? [];
  const pair = pickDefaultPair(scans.value);
  if (pair) {
    picked.value = [pair.from, pair.to];
    await compare();
  }
};

const togglePick = (id) => {
  picked.value = toggleComparePick(picked.value, id);
};

watch(
  () => [props.open, props.image],
  ([isOpen]) => {
    if (isOpen) load();
  },
  { immediate: true },
);
</script>

<style scoped>
.supply-modal { width: min(900px, 100%); max-width: 900px; max-height: 88vh; overflow-y: auto; }
.supply-image { display: block; color: var(--text-mute); font-size: 0.8rem; margin-top: 0.25rem; word-break: break-all; }
.supply-state { padding: 1.5rem; text-align: center; color: var(--text-mute); }
.supply-error { color: var(--error); }
.supply-hint { color: var(--text-dim); font-size: 0.85rem; margin: 0 0 0.75rem; }
.supply-muted { color: var(--text-mute); font-size: 0.8rem; }
.supply-table-wrap { overflow-x: auto; }
.supply-table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
.supply-table th { text-align: left; color: var(--text-mute); font-weight: 600; padding: 0.45rem; }
.supply-table td { padding: 0.45rem; border-top: 1px solid var(--border); vertical-align: middle; }
.supply-actions { display: flex; gap: 0.75rem; align-items: center; margin: 0.9rem 0; }
.supply-diff { border-top: 1px solid var(--border); padding-top: 0.75rem; }
.supply-diff h4 { margin: 0 0 0.5rem; display: flex; gap: 0.6rem; align-items: center; }
.supply-check { display: flex; gap: 0.5rem; align-items: center; font-size: 0.82rem; margin-bottom: 0.6rem; }
.diff-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 0.4rem; }
.diff-list li { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; padding: 0.45rem 0.6rem; border-radius: var(--radius-md); background: var(--bg-input); border-left: 3px solid var(--border); }
.hint-new { color: var(--error); font-weight: 700; }
.hint-fixed { color: var(--success); font-weight: 700; }
.diff-list li.diff-new { border-left-color: var(--error); }
.diff-list li.diff-fixed { border-left-color: var(--success); }
.diff-list li.diff-same { opacity: 0.75; }
.diff-list li.diff-new .diff-sign { color: var(--error); }
.diff-list li.diff-fixed .diff-sign { color: var(--success); }
.diff-sign { font-weight: 800; width: 1rem; text-align: center; }
.vuln-id.plain { text-decoration: none; cursor: default; }
.prio { font-size: 0.7rem; font-weight: 800; padding: 0.1rem 0.45rem; border-radius: 4px; text-transform: uppercase; }
.prio-urgent { background: rgba(var(--error-rgb), 0.2); color: var(--error); }
.prio-high { background: rgba(var(--warning-rgb), 0.2); color: var(--warning); }
.prio-medium { background: rgba(var(--accent-rgb), 0.18); color: var(--accent); }
.prio-low { background: var(--bg-subtle); color: var(--text-mute); }
.sev-badge { font-size: 0.72rem; padding: 0.15rem 0.45rem; border-radius: 4px; font-weight: 700; margin-right: 0.25rem; }
.sev-badge.critical { background: rgba(var(--error-rgb), 0.2); color: var(--error); }
.sev-badge.high { background: rgba(249, 115, 22, 0.2); color: #f97316; }
.sev-badge.medium { background: rgba(var(--warning-rgb), 0.2); color: var(--warning); }
.sev-badge.low { background: var(--bg-subtle); color: var(--text-main); }
.sev-badge.success { background: rgba(var(--success-rgb), 0.2); color: var(--success); }
.vuln-badge { font-size: 0.65rem; padding: 0.15rem 0.4rem; border-radius: 4px; font-weight: 800; text-transform: uppercase; }
.vuln-badge.critical { background: var(--error); color: white; }
.vuln-badge.high { background: #f97316; color: white; }
.vuln-badge.medium { background: var(--warning); color: #1e293b; }
.vuln-badge.low { background: var(--bg-subtle); color: var(--text-main); }
.vuln-badge.unknown { background: var(--bg-subtle); color: var(--text-mute); border: 1px solid var(--border); }
.vuln-id { font-weight: 700; color: var(--accent); text-decoration: none; }
.vuln-id:hover { text-decoration: underline; }
.vuln-pkg { font-size: 0.82rem; color: var(--text-dim); }
</style>
