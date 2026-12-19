<template>
  <ModalShell :title="action.label" :busy="busy" @close="$emit('close')">
    <p class="inbox-params">
      <code>{{ action.op_id }}</code>
      <span v-if="paramText"> · {{ paramText }}</span>
    </p>

    <p v-if="phase === 'planning'" class="inbox-why" role="status">Checking what this would do…</p>

    <template v-else>
      <p v-if="result.message" class="inbox-plan" role="status" aria-live="polite">{{ result.message }}</p>
      <ul v-if="result.findings.length" class="inbox-findings" aria-label="Checks before running">
        <li v-for="(f, i) in result.findings" :key="i">
          <span class="badge" :class="severityClass(f.severity)">{{ f.severity }}</span>
          <span>{{ f.message }}</span>
        </li>
      </ul>
      <p v-if="phase === 'ready'" class="inbox-params">
        This was a dry run: nothing has been changed yet. Run it to apply the change; it is recorded in the audit log.
      </p>
      <p v-else-if="phase === 'done'" class="inbox-params">Done. The inbox will update once the problem is gone.</p>
      <p v-else-if="phase === 'denied'" class="inbox-params">Your account is not allowed to run this operation.</p>
    </template>

    <template #actions>
      <button type="button" class="inbox-btn" data-autofocus :disabled="busy" @click="$emit('close')">
        {{ phase === 'done' ? 'Close' : 'Cancel' }}
      </button>
      <button
        v-if="phase === 'blocked' && result.canForce && isAdmin"
        type="button"
        class="inbox-btn inbox-btn--danger"
        @click="run(true)"
      >
        Override and run
      </button>
      <button v-if="phase === 'ready'" type="button" class="inbox-btn inbox-btn--primary" @click="run(false)">Run now</button>
    </template>
  </ModalShell>
</template>

<script setup>
// Confirms an operation action. It first asks the server for a dry run and
// shows the plan and any preflight findings, and only runs the operation for
// real once the person has seen them and clicked "Run now".
import { ref, reactive, computed, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { severityClass } from '../_shared/format.js';
import { showToast } from '../../utils/sharedState';
import { operationBody, operationRunPath, summarizeRun } from './inboxHelpers.js';
import ModalShell from './ModalShell.vue';

const props = defineProps({
  action: { type: Object, required: true }, // { label, op_id, params }
  isAdmin: { type: Boolean, default: false },
});
const emit = defineEmits(['close', 'done']);

// planning → ready | blocked | denied | failed → running → done | blocked | failed
const phase = ref('planning');
const result = reactive({ message: '', findings: [], canForce: false });

const busy = computed(() => phase.value === 'planning' || phase.value === 'running');
const paramText = computed(() =>
  Object.entries(props.action.params || {})
    .map(([k, v]) => `${k}: ${v}`)
    .join(', '),
);

const phaseFor = (status) => {
  switch (status) {
    case 'dry_run':
      return 'ready';
    case 'succeeded':
      return 'done';
    case 'blocked':
      return 'blocked';
    case 'denied':
      return 'denied';
    default:
      return 'failed';
  }
};

const call = async (dryRun, force) => {
  const res = await api(operationRunPath(props.action), { method: 'POST', body: operationBody(props.action, { dryRun, force }) });
  const summary = summarizeRun(res);
  result.message = summary.message;
  result.findings = summary.findings;
  result.canForce = summary.canForce;
  return summary;
};

const run = async (force) => {
  if (busy.value) return;
  phase.value = 'running';
  const summary = await call(false, force);
  phase.value = phaseFor(summary.status);
  if (phase.value === 'done') {
    showToast('Done', summary.message || props.action.label, 'success');
    emit('done');
  }
};

onMounted(async () => {
  const summary = await call(true, false);
  phase.value = phaseFor(summary.status);
});
</script>
