<template>
  <div class="au-stack">
    <div class="au-row between">
      <p class="au-dim au-grow">What each rule decided and why: acted, only logged in dry-run, held back by a cooldown or a maintenance window, stopped by the breaker, or refused.</p>
      <button type="button" class="au-btn" :disabled="loading" @click="load(true)">Refresh</button>
    </div>

    <div class="au-row">
      <div class="au-field">
        <label for="log-rule">Rule</label>
        <select id="log-rule" v-model="ruleId" class="au-input">
          <option value="">All rules</option>
          <option v-for="r in rules" :key="r.id" :value="String(r.id)">{{ r.name }}</option>
        </select>
      </div>
      <div class="au-field">
        <label for="log-decision">Decision</label>
        <select id="log-decision" v-model="decision" class="au-input">
          <option value="">Any decision</option>
          <option v-for="d in DECISIONS" :key="d" :value="d">{{ decisionInfo(d).label }}</option>
        </select>
      </div>
    </div>

    <p v-if="loading && !loaded" class="au-dim" role="status">Loading the log…</p>
    <div v-else-if="error && !rows.length" class="au-callout bad" role="alert">
      <p>Could not load the log: {{ error }}</p>
      <button type="button" class="au-btn au-btn-sm" style="margin-top: 0.5rem" @click="load(true)">Try again</button>
    </div>
    <div v-else-if="!rows.length" class="au-card au-empty">
      <h3>Nothing logged yet</h3>
      <p>{{ ruleId || decision ? 'No decision matches these filters.' : 'Once a rule sees something it could act on, the decision shows up here, even while it is in dry-run.' }}</p>
    </div>

    <div v-else class="au-card au-table-wrap">
      <p v-if="error" class="au-error" role="alert">Could not refresh the log: {{ error }}</p>
      <table class="au-table">
        <caption class="au-help" style="text-align: left">Newest first</caption>
        <thead>
          <tr><th scope="col">When</th><th scope="col">Rule</th><th scope="col">Target</th><th scope="col">Decision</th><th scope="col">What happened</th><th scope="col"><span class="sr-only">Details</span></th></tr>
        </thead>
        <tbody>
          <template v-for="r in rows" :key="r.id">
            <tr>
              <td :title="new Date(r.time).toLocaleString()">{{ timeAgo(r.time) }}</td>
              <td>{{ r.rule_name || `#${r.rule_id}` }}</td>
              <td><code>{{ r.subject }}</code></td>
              <td><span class="au-chip badge" :class="toneClass(decisionInfo(r.decision).tone)">{{ decisionInfo(r.decision).label }}</span></td>
              <td>{{ r.message }}</td>
              <td>
                <button v-if="r.evidence" type="button" class="au-btn au-btn-sm" :aria-expanded="open === r.id" @click="open = open === r.id ? 0 : r.id">Evidence</button>
              </td>
            </tr>
            <tr v-if="open === r.id">
              <td colspan="6">
                <dl class="au-evidence">
                  <template v-for="(v, k) in r.evidence" :key="k">
                    <dt>{{ k }}</dt>
                    <dd>{{ typeof v === 'object' ? JSON.stringify(v) : v }}</dd>
                  </template>
                  <template v-if="r.run_id">
                    <dt>operation run</dt>
                    <dd>#{{ r.run_id }}</dd>
                  </template>
                </dl>
              </td>
            </tr>
          </template>
        </tbody>
      </table>
      <div class="au-row" style="margin-top: 0.6rem">
        <button v-if="more" type="button" class="au-btn au-btn-sm" :disabled="loading" @click="load(false)">Load older</button>
        <span class="au-muted">{{ rows.length }} shown. The log keeps 30 days.</span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { DECISIONS, decisionInfo, toneClass } from './forms.js';

const props = defineProps({ initialRuleId: { type: Number, default: null } });

const PAGE = 100;
const rules = ref([]);
const rows = ref([]);
const loading = ref(true);
const loaded = ref(false);
const error = ref('');
const more = ref(false);
const open = ref(0);
const ruleId = ref(props.initialRuleId ? String(props.initialRuleId) : '');
const decision = ref('');
let timer = null;
let loadSeq = 0;

watch(
  () => props.initialRuleId,
  (id) => {
    ruleId.value = id ? String(id) : '';
  },
);
watch([ruleId, decision], () => {
  open.value = 0;
  load(true);
});

// load fetches the first page, or with fresh=false the page older than the last row.
async function load(fresh = true) {
  const mine = ++loadSeq;
  loading.value = true;
  const query = new URLSearchParams({ limit: String(PAGE) });
  if (ruleId.value) query.set('rule_id', ruleId.value);
  if (decision.value) query.set('decision', decision.value);
  if (!fresh && rows.value.length) query.set('before', String(rows.value[rows.value.length - 1].id));
  const res = await api(`/api/automation/log?${query}`);
  if (mine !== loadSeq) return;
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    if (fresh && !loaded.value) loaded.value = true;
    return;
  }
  error.value = '';
  loaded.value = true;
  const page = res.data ?? [];
  rows.value = fresh ? page : [...rows.value, ...page];
  more.value = page.length === PAGE;
}

async function loadRules() {
  const res = await api('/api/automation/rules');
  if (res.ok) rules.value = res.data ?? [];
}

onMounted(() => {
  loadRules();
  load(true);
  timer = setInterval(() => {
    if (!document.hidden && rows.value.length <= PAGE) load(true);
  }, 30000);
});
onBeforeUnmount(() => {
  clearInterval(timer);
  loadSeq += 1;
});
</script>

<style scoped>
.au-evidence { display: grid; grid-template-columns: max-content 1fr; gap: 0.2rem 1rem; margin: 0; font-size: 0.8rem; }
.au-evidence dt { color: var(--text-mute); }
.au-evidence dd { margin: 0; word-break: break-word; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
