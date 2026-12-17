<template>
  <div class="pol-panel" style="margin-top: 1rem;">
    <div class="pol-head">
      <div>
        <strong>Policy & Quota Check</strong>
        <span class="pol-muted" style="margin: 0 0 0 0.5rem;">Preview guardrails before launch</span>
      </div>
      <button
        type="button"
        class="pol-btn"
        :disabled="busy || !form?.image?.trim()"
        @click="runCheck"
      >
        {{ busy ? 'Checking…' : result ? 'Re-check' : 'Check Policy' }}
      </button>
    </div>

    <p v-if="error" class="pol-state pol-state-error">{{ error }}</p>

    <div v-if="result">
      <div class="pol-row">
        <span class="badge" :class="policyEffectClass(result.decision)">{{ result.decision }}</span>
        <span style="font-size: 0.83rem;">{{ policyDecisionSummary(result) }}</span>
      </div>
      <ul v-if="allItems.length" class="pol-findings">
        <li v-for="(v, i) in allItems" :key="v.rule_id + i" class="pol-finding">
          <span class="badge" :class="policyEffectClass(v.effect)">{{ v.effect }}</span>
          <div>
            <strong>{{ v.message }}</strong>
            <span v-if="v.remediation" class="pol-remediation">{{ v.remediation }}</span>
          </div>
        </li>
      </ul>
      <div v-if="result.approval_required" class="pol-row" style="margin-top: 0.6rem;">
        <button type="button" class="pol-btn pol-btn-primary" :disabled="reqBusy" @click="requestApproval">
          {{ reqBusy ? 'Requesting…' : 'Request Approval' }}
        </button>
        <span v-if="requestedId" style="font-size: 0.8rem;">
          Approval #{{ requestedId }} requested (<router-link to="/approvals">Approvals</router-link>).
        </span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue';
import { api } from '../_shared/api.js';
import { buildCreateSimPayload, policyDecisionSummary, policyEffectClass } from './helpers.js';
import './policy.css';

const props = defineProps({ form: { type: Object, required: true } });

const busy = ref(false);
const reqBusy = ref(false);
const error = ref('');
const result = ref(null);
const requestedId = ref(null);

const allItems = computed(() => {
  if (!result.value) return [];
  return [
    ...(result.value.violations || []),
    ...(result.value.approval_triggers || []),
    ...(result.value.warnings || []),
  ];
});

const runCheck = async () => {
  const payload = buildCreateSimPayload(props.form);
  if (!payload) return;
  busy.value = true;
  error.value = '';
  const res = await api('/api/policy/simulate', { method: 'POST', body: payload });
  busy.value = false;
  if (!res.ok) {
    error.value = res.error;
    result.value = null;
    return;
  }
  result.value = res.data;
};

const requestApproval = async () => {
  const payload = buildCreateSimPayload(props.form);
  if (!payload) return;
  reqBusy.value = true;
  const res = await api('/api/approvals/request', {
    method: 'POST',
    body: {
      create_request: payload.create_request,
      reason: `Create container ${payload.create_request.name || payload.create_request.image}`,
    },
  });
  reqBusy.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  requestedId.value = res.data.id;
  if (props.form) {
    props.form.approval_id = res.data.id;
  }
};
</script>
