<template>
  <section class="pol-panel" style="margin-top: 1rem;" aria-labelledby="pol-stack-title">
    <div class="pol-head">
      <div>
        <h3 id="pol-stack-title">Policy Check</h3>
        <p class="pol-muted" style="margin: 0.2rem 0 0;">
          Simulate guardrails and team quotas against the current Compose definition before saving or deploying.
        </p>
      </div>
      <div class="pol-row">
        <button type="button" class="pol-btn pol-btn-primary" :disabled="busy || !stack?.compose_content" @click="runCheck">
          {{ busy ? 'Checking…' : result ? 'Re-check Policy' : 'Check Policy' }}
        </button>
      </div>
    </div>

    <p v-if="error" class="pol-state pol-state-error" role="alert">{{ error }}</p>

    <div v-if="result">
      <div class="pol-row">
        <span class="badge" :class="policyEffectClass(result.decision)">{{ result.decision }}</span>
        <strong>{{ policyDecisionSummary(result) }}</strong>
        <span class="badge badge-dim">profile: {{ result.profile }}</span>
      </div>

      <ul v-if="allItems.length" class="pol-findings">
        <li v-for="(v, i) in allItems" :key="v.rule_id + i" class="pol-finding">
          <span class="badge" :class="policyEffectClass(v.effect)">{{ v.effect }}</span>
          <div>
            <strong>{{ v.workload ? `[${v.workload}] ` : '' }}{{ v.message }}</strong>
            <code> ({{ v.rule_id }})</code>
            <span v-if="v.remediation" class="pol-remediation">Remediation: {{ v.remediation }}</span>
          </div>
        </li>
      </ul>

      <div v-if="result.approval_required" class="pol-row" style="margin-top: 0.75rem;">
        <button type="button" class="pol-btn pol-btn-primary" :disabled="reqBusy" @click="requestApproval">
          {{ reqBusy ? 'Requesting…' : 'Request Approval for Deploy' }}
        </button>
        <span v-if="requestedId" class="pol-muted" style="margin: 0;">
          Approval request #{{ requestedId }} created (<router-link to="/approvals">view approvals</router-link>).
        </span>
      </div>
    </div>
  </section>
</template>

<script setup>
import { ref, computed, watch } from 'vue';
import { api } from '../_shared/api.js';
import { buildStackSimPayload, policyDecisionSummary, policyEffectClass } from './helpers.js';
import './policy.css';

const props = defineProps({ stack: { type: Object, default: null } });

const busy = ref(false);
const reqBusy = ref(false);
const error = ref('');
const result = ref(null);
const requestedId = ref(null);
let checkSeq = 0;

const allItems = computed(() => {
  if (!result.value) return [];
  return [
    ...(result.value.violations || []),
    ...(result.value.approval_triggers || []),
    ...(result.value.warnings || []),
  ];
});

const runCheck = async () => {
  const payload = buildStackSimPayload(props.stack);
  if (!payload || busy.value) return;
  const seq = ++checkSeq;
  busy.value = true;
  error.value = '';
  const res = await api('/api/policy/simulate', { method: 'POST', body: payload });
  if (seq !== checkSeq) return;
  busy.value = false;
  if (!res.ok) {
    error.value = res.error;
    result.value = null;
    return;
  }
  result.value = res.data;
};

const requestApproval = async () => {
  if (!props.stack || reqBusy.value) return;
  reqBusy.value = true;
  const res = await api('/api/approvals/request', {
    method: 'POST',
    body: {
      stack_name: props.stack.name,
      compose_content: props.stack.compose_content,
      env_content: props.stack.env_content || '',
      reason: `Deploy stack ${props.stack.name}`,
    },
  });
  reqBusy.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  error.value = '';
  requestedId.value = res.data.id;
};

// Another stack, or an edit of this one, makes an earlier verdict out of date.
watch(
  () => props.stack?.id,
  () => {
    checkSeq += 1;
    busy.value = false;
    result.value = null;
    error.value = '';
    requestedId.value = null;
  },
);

watch(
  () => [props.stack?.compose_content, props.stack?.env_content],
  () => {
    checkSeq += 1;
    busy.value = false;
    result.value = null;
    error.value = '';
  },
);
</script>
