<template>
  <section class="au-card au-stack" :aria-labelledby="headingId">
    <div class="au-row between">
      <h3 :id="headingId">Backtest</h3>
      <div class="au-row">
        <label :for="`${headingId}-days`" class="au-label">Look back</label>
        <select :id="`${headingId}-days`" v-model.number="days" class="au-input" style="width: auto">
          <option v-for="d in [1, 3, 7, 14, 30]" :key="d" :value="d">{{ d === 1 ? '1 day' : `${d} days` }}</option>
        </select>
        <button type="button" class="au-btn au-btn-sm au-btn-primary" :disabled="loading || !canRun" @click="run">
          {{ loading ? 'Replaying…' : 'Run backtest' }}
        </button>
      </div>
    </div>
    <p class="au-help">
      Replays the trigger against the history LightHouse stored and applies the same guards the rule would. Nothing is run and nothing is changed.
    </p>
    <p v-if="!canRun && !result" class="au-help">Fix the highlighted fields first; the backtest needs a valid trigger and scope.</p>

    <div aria-live="polite" class="au-stack">
      <p v-if="error" class="au-error" role="alert">{{ error }}</p>

      <template v-if="result">
        <div class="au-callout" :class="result.supported ? 'info' : 'warn'">
          <p>{{ summary }}</p>
        </div>

        <div v-if="result.supported" class="au-row" role="list" aria-label="Backtest totals">
          <div class="au-stat" role="listitem"><strong>{{ result.would_fire }}</strong><span>would act</span></div>
          <div class="au-stat" role="listitem"><strong>{{ result.events_considered }}</strong><span>matching events</span></div>
          <div class="au-stat" role="listitem"><strong>{{ result.skipped.cooldown }}</strong><span>cooling down</span></div>
          <div class="au-stat" role="listitem"><strong>{{ result.skipped.maintenance }}</strong><span>in maintenance</span></div>
          <div class="au-stat" role="listitem"><strong>{{ result.skipped.scope }}</strong><span>production, no opt-in</span></div>
          <div class="au-stat" role="listitem"><strong>{{ result.skipped.breaker }}</strong><span>stopped by the breaker</span></div>
        </div>

        <div v-if="result.breaker_would_open" class="au-callout bad">
          <p>The circuit breaker would have opened in this period: the rule would have stopped acting and asked a person to take over.</p>
        </div>

        <div v-if="result.current" class="au-callout" :class="result.current.would_fire ? 'warn' : 'good'">
          <p>
            The disk is {{ result.current.used_percent.toFixed(1) }}% full right now (limit {{ result.current.limit_percent }}%):
            {{ result.current.would_fire ? 'the rule would act now.' : 'the rule would not act.' }}
          </p>
        </div>

        <div v-if="actualEntries.length" class="au-stack">
          <h4>What this rule really decided in the same period</h4>
          <div class="au-row">
            <span v-for="[decision, n] in actualEntries" :key="decision" class="au-chip badge" :class="toneClass(decisionInfo(decision).tone)">
              {{ decisionInfo(decision).label }}: {{ n }}
            </span>
          </div>
        </div>

        <div v-if="result.per_day.length" class="au-stack">
          <h4>Per day</h4>
          <div class="au-bars" role="img" :aria-label="`Would act per day: ${result.per_day.map((d) => `${d.date} ${d.would_fire}`).join(', ')}`">
            <div v-for="d in result.per_day" :key="d.date" class="au-bar" :style="{ height: `${Math.max(8, (d.would_fire / maxPerDay) * 100)}%` }" :title="`${d.date}: ${d.would_fire}`"></div>
          </div>
        </div>

        <div v-if="result.timeline.length" class="au-table-wrap">
          <table class="au-table">
            <caption class="au-help" style="text-align: left">
              Timeline{{ result.timeline_truncated ? ` (the first ${result.timeline.length} entries)` : '' }}
            </caption>
            <thead>
              <tr><th scope="col">When</th><th scope="col">Container</th><th scope="col">Decision</th><th scope="col">Why</th></tr>
            </thead>
            <tbody>
              <tr v-for="(p, i) in result.timeline" :key="i">
                <td>{{ when(p.time) }}</td>
                <td><code>{{ p.subject }}</code></td>
                <td><span class="au-chip badge" :class="toneClass(decisionInfo(p.decision).tone)">{{ decisionInfo(p.decision).label }}</span></td>
                <td>{{ p.message }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="au-callout warn">
          <p><strong>This is an approximation.</strong></p>
          <ul>
            <li v-for="(note, i) in result.approximations" :key="i">{{ note }}</li>
          </ul>
        </div>

        <p v-if="result.sources.length" class="au-help">
          Read: {{ result.sources.map((s) => `${s.name} (${s.rows})`).join(', ') }}.
        </p>
      </template>
    </div>
  </section>
</template>

<script setup>
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import { api } from '../_shared/api.js';
import { backtestSummary, decisionInfo, toneClass } from './forms.js';

const props = defineProps({
  // The saved rule to replay; without it the unsaved `payload` is replayed.
  ruleId: { type: Number, default: null },
  payload: { type: Object, default: null },
  // False while the definition is not valid enough to replay.
  ready: { type: Boolean, default: true },
});

const headingId = `backtest-${Math.random().toString(36).slice(2, 8)}`;
const days = ref(7);
const loading = ref(false);
const error = ref('');
const result = ref(null);
let runSeq = 0;

const canRun = computed(() => props.ready && (props.ruleId !== null || props.payload !== null));
const summary = computed(() => backtestSummary(result.value));
const maxPerDay = computed(() => Math.max(1, ...(result.value?.per_day ?? []).map((d) => d.would_fire)));
const actualEntries = computed(() => Object.entries(result.value?.actual ?? {}).filter(([, n]) => n > 0));
const when = (t) => new Date(t).toLocaleString();

// A result describes the definition it replayed: once that changes it is
// dropped, together with any request still in flight.
watch(
  () => JSON.stringify(props.payload),
  () => {
    runSeq += 1;
    loading.value = false;
    result.value = null;
    error.value = '';
  },
);
onBeforeUnmount(() => {
  runSeq += 1;
});

async function run() {
  if (loading.value) return;
  const mine = ++runSeq;
  loading.value = true;
  error.value = '';
  const res =
    props.ruleId !== null
      ? await api(`/api/automation/rules/${props.ruleId}/backtest`, { method: 'POST', body: { days: days.value } })
      : await api('/api/automation/backtest', { method: 'POST', body: { ...props.payload, days: days.value } });
  if (mine !== runSeq) return;
  loading.value = false;
  if (res.ok) {
    result.value = res.data;
  } else {
    result.value = null;
    error.value = res.error;
  }
}
</script>
