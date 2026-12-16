<template>
  <section class="sf-panel" aria-labelledby="sf-check-title">
    <div class="sf-head">
      <h3 id="sf-check-title" class="sf-title">Check before deploying</h3>
      <button type="button" class="sf-btn sf-btn-primary" :disabled="busy || !stack || !stack.id" @click="run">
        {{ busy ? 'Checking…' : result ? 'Check again' : 'Check this stack' }}
      </button>
    </div>
    <p class="sf-hint">
      Looks for clashing ports and names, missing networks and volumes, unset variables, images built for another CPU,
      a full disk and mounts that hand over the host, and shows which services a deploy would recreate. Nothing is
      changed and no registry is contacted.
      <template v-if="canEdit">The text in the editor is checked, saved or not.</template>
      <template v-else>The saved definition is checked.</template>
    </p>

    <p v-if="busy && !result" class="sf-state" role="status">Checking…</p>
    <p v-else-if="error" class="sf-state sf-state-error" role="alert">
      {{ error }}
      <button type="button" class="sf-btn" @click="run">Try again</button>
    </p>

    <div v-if="result" class="sf-check-result" aria-live="polite">
      <p class="sf-check-summary" :class="result.ok ? 'sf-outcome-ok' : 'sf-outcome-bad'">
        {{ summary }}
        <small v-if="stale" class="sf-muted"> — the editor has changed since this check; check again.</small>
      </p>

      <ul v-if="result.findings.length" class="sf-findings" aria-label="Findings, most serious first">
        <li v-for="(f, i) in result.findings" :key="f.code + i" class="sf-finding">
          <span class="badge" :class="severityClass(f.severity)">{{ f.severity }}</span>
          <span>
            {{ f.message }}
            <span class="sf-finding-code">{{ f.code }}<template v-if="f.overridable"> · an administrator can proceed anyway</template></span>
          </span>
        </li>
      </ul>
      <p v-else class="sf-state">Nothing to report.</p>

      <div v-if="groups.length" class="sf-plan">
        <h4>What a deploy would do{{ result.plan ? ` (compared with ${result.plan.baseline})` : '' }}</h4>
        <dl>
          <template v-for="g in groups" :key="g.key">
            <dt>{{ g.label }}</dt>
            <dd>{{ g.items.join(', ') }}</dd>
          </template>
        </dl>
      </div>
    </div>
  </section>
</template>

<script setup>
import { ref, computed, watch } from 'vue';
import { api } from '../_shared/api.js';
import { severityClass } from '../_shared/format.js';
import { sharedState } from '../../utils/sharedState';
import { canEditStacks, preflightRequest, preflightSummary, planGroups } from './stacks.js';
import './safety.css';

const props = defineProps({ stack: { type: Object, default: null } });

const busy = ref(false);
const error = ref('');
const result = ref(null);
const checkedKey = ref('');
let seq = 0;

const canEdit = computed(() => canEditStacks(sharedState.currentUser));
const summary = computed(() => preflightSummary(result.value));
const groups = computed(() => planGroups(result.value && result.value.plan));
const requestKey = () => JSON.stringify(preflightRequest(props.stack, sharedState.currentUser));
const stale = computed(() => !!result.value && requestKey() !== checkedKey.value);

async function run() {
  const body = preflightRequest(props.stack, sharedState.currentUser);
  if (!body) return;
  const mine = ++seq;
  busy.value = true;
  error.value = '';
  const res = await api('/api/preflight/stack', { method: 'POST', body });
  if (mine !== seq) return;
  busy.value = false;
  if (!res.ok) {
    error.value = res.error;
    result.value = null;
    return;
  }
  result.value = { ...res.data, findings: res.data.findings || [] };
  checkedKey.value = JSON.stringify(body);
}

// A different stack starts with a clean slate.
watch(
  () => props.stack && props.stack.id,
  () => {
    seq++;
    busy.value = false;
    error.value = '';
    result.value = null;
  },
);
</script>
