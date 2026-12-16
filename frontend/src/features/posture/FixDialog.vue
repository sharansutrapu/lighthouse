<template>
  <PstModal :title="fix.label || 'Apply fix'" :busy="phase === 'applying'" @close="$emit('close')">
    <p class="pst-dim" style="margin-top: 0">
      <strong>{{ finding.title }}</strong> on <strong>{{ finding.subject }}</strong>
    </p>

    <div v-if="phase === 'previewing'" class="pst-notice pst-notice-info" role="status" aria-live="polite">
      <span class="pst-spinner" aria-hidden="true"></span> Checking what this would change&hellip;
    </div>

    <template v-else>
      <div v-if="outcome" class="pst-notice" :class="noticeClass" :role="phase === 'failed' ? 'alert' : 'status'">
        <div>
          <strong>{{ outcomeTitle }}</strong>
          <div v-if="outcome.message">{{ outcome.message }}</div>
        </div>
      </div>

      <ul v-if="outcome && outcome.findings.length" class="pst-list" aria-label="Checks before the change">
        <li v-for="(f, i) in outcome.findings" :key="i">
          <span class="badge" :class="checkClass(f.severity)">{{ f.severity }}</span>
          <span>{{ f.message }}</span>
        </li>
      </ul>

      <dl v-if="paramRows.length" class="pst-kv" style="margin-top: 0.9rem">
        <template v-for="row in paramRows" :key="row.label">
          <dt>{{ row.label }}</dt>
          <dd>{{ row.value }}</dd>
        </template>
      </dl>

      <p v-if="fix.description" class="pst-muted pst-small" style="margin-bottom: 0">{{ fix.description }}</p>
    </template>

    <template #footer>
      <button type="button" class="btn pst-btn-secondary" data-autofocus :disabled="phase === 'applying'" @click="$emit('close')">Cancel</button>
      <button
        v-if="phase === 'blocked' && outcome && outcome.canForce"
        type="button"
        class="btn pst-btn-danger"
        @click="apply(true)"
      >
        Override and apply
      </button>
      <button type="button" class="btn pst-btn-primary" :disabled="phase !== 'ready'" @click="apply(false)">
        {{ phase === 'applying' ? 'Applying…' : 'Apply fix' }}
      </button>
    </template>
  </PstModal>
</template>

<script setup>
// One-click fix confirmation. It always dry-runs the operation first (through
// the operations API, so permissions, preflight checks, policy and audit apply
// exactly as for any other change), shows the plan and the checks, and only
// then lets the person apply it.
import { computed, onMounted, ref } from 'vue';
import { api } from '../_shared/api.js';
import { interpretOpResponse, opRequest, paramLabel } from './postureHelpers.js';
import PstModal from './PstModal.vue';
import './posture.css';

const props = defineProps({
  // A finding as returned by GET /api/posture/findings, with a fix that has an op_id.
  finding: { type: Object, required: true },
});
const emit = defineEmits(['close', 'done']);

const fix = computed(() => props.finding.fix || {});
const phase = ref('previewing'); // previewing | ready | blocked | failed | applying
const outcome = ref(null);

const path = computed(() => `/api/operations/${encodeURIComponent(fix.value.op_id)}/run`);

const paramRows = computed(() =>
  Object.entries(fix.value.params || {}).map(([key, value]) => ({
    label: paramLabel(key),
    value: key === 'container' ? props.finding.subject : value,
  })),
);

const outcomeTitle = computed(() => {
  switch (phase.value) {
    case 'ready':
      return 'Nothing has been changed yet. This is what would happen:';
    case 'applying':
      return 'Applying the change…';
    case 'blocked':
      return 'This change is blocked';
    case 'failed':
      return outcome.value?.status === 'denied' ? 'Not permitted' : 'The change could not be made';
    default:
      return '';
  }
});

const noticeClass = computed(() => ({
  'pst-notice-info': phase.value === 'ready' || phase.value === 'applying',
  'pst-notice-warn': phase.value === 'blocked',
  'pst-notice-error': phase.value === 'failed',
}));

const checkClass = (severity) => (severity === 'block' ? 'badge-error' : severity === 'warn' ? 'badge-warning' : 'badge-dim');

onMounted(async () => {
  const res = await api(path.value, { method: 'POST', body: opRequest(fix.value, { dryRun: true }) });
  outcome.value = interpretOpResponse(res);
  if (outcome.value.status === 'dry_run') phase.value = 'ready';
  else phase.value = outcome.value.status === 'blocked' ? 'blocked' : 'failed';
});

const apply = async (force) => {
  phase.value = 'applying';
  const res = await api(path.value, { method: 'POST', body: opRequest(fix.value, { dryRun: false, force }) });
  const result = interpretOpResponse(res);
  if (result.status === 'succeeded') {
    emit('done', { message: result.message || 'The fix was applied.' });
    return;
  }
  outcome.value = result;
  phase.value = result.status === 'blocked' ? 'blocked' : 'failed';
};
</script>
