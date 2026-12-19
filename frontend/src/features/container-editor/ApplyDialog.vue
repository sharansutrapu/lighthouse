<template>
  <EditorModal :title="step === 'result' ? 'Result' : title" size="lg" :busy="step === 'running'" @close="$emit('close')">
    <template v-if="step === 'confirm'">
      <p class="ce-muted">{{ MODE_TEXT[verdict.mode] }}</p>
      <p v-if="verdict.mode === 'recreate'" class="ce-hint">
        Volumes and networks are kept. The old container is stopped, renamed and removed only once the new one is running
        and healthy; if it does not come up within {{ healthTimeout || 60 }} seconds, the old one is restored.
      </p>

      <div v-if="highRisk.length" class="ce-banner ce-banner-warn">
        <strong>{{ plural(highRisk.length, 'high-risk change') }}</strong>
        <ul class="ce-problems" style="color: inherit">
          <li v-for="change in highRisk" :key="change.path">{{ describeChange(change) }}</li>
        </ul>
      </div>

      <ChangeList v-if="plan && plan.changes.length" :changes="plan.changes" />

      <div class="ce-grid">
        <Field v-if="verdict.mode === 'recreate'" label="Wait for the new container (seconds)" hint="How long the new container may take to run and, if it has a healthcheck, become healthy." :error="healthError" v-slot="{ id, describedby, invalid }">
          <input :id="id" v-model="healthTimeout" class="ce-input" type="number" min="1" max="600" inputmode="numeric" :aria-describedby="describedby" :aria-invalid="invalid ? 'true' : undefined" />
        </Field>
        <Field label="Note for the history (optional)" class="ce-span-all" v-slot="{ id }">
          <input :id="id" v-model="note" class="ce-input" type="text" maxlength="500" placeholder="Why are you making this change?" />
        </Field>
      </div>
      <label v-if="verdict.mode === 'recreate'" class="ce-check">
        <input v-model="keepOld" type="checkbox" />
        <span>Keep the old container (stopped, under a new name) instead of removing it.</span>
      </label>
      <label v-if="verdict.mode === 'in_place'" class="ce-check">
        <input v-model="alwaysRecreate" type="checkbox" />
        <span>Recreate the container instead of updating it in place.</span>
      </label>
    </template>

    <div v-else-if="step === 'running'" class="ce-progress">
      <span class="ce-spinner ce-spinner-lg" role="status" aria-label="Working"></span>
      <div>
        <strong>{{ verdict.mode === 'in_place' ? 'Updating…' : 'Recreating the container…' }}</strong>
        <p class="ce-hint">
          {{ verdict.mode === 'in_place'
            ? 'This takes a moment.'
            : 'Stopping the old container, starting the new one and waiting for it to be healthy. This can take a minute; keep this page open.' }}
        </p>
      </div>
    </div>

    <RunResult v-else-if="result" :result="result" :subject="subject" />

    <template #footer>
      <template v-if="step === 'confirm'">
        <button type="button" class="ce-btn ce-btn-secondary" data-autofocus @click="$emit('close')">Cancel</button>
        <button type="button" class="ce-btn ce-btn-primary" :disabled="!!healthError" @click="start">
          {{ verdict.mode === 'in_place' ? 'Apply without restart' : 'Recreate container' }}
        </button>
      </template>
      <template v-else-if="step === 'result'">
        <button type="button" class="ce-btn ce-btn-secondary" data-autofocus @click="$emit('close')">
          {{ result && result.ok ? 'Keep editing' : 'Back to the editor' }}
        </button>
        <button v-if="result && result.ok" type="button" class="ce-btn ce-btn-primary" @click="$emit('done', result)">
          Open container
        </button>
      </template>
    </template>
  </EditorModal>
</template>

<script setup>
// Confirms a change, runs it and shows the outcome. The caller supplies `run`
// (apply or revert); the dialog gathers the options that go with it and keeps
// the result on screen, including the reason for a rollback.
import { computed, ref } from 'vue';
import { plural } from '../_shared/format.js';
import { MODE_TEXT, describeChange } from './editorChanges.js';
import ChangeList from './ChangeList.vue';
import EditorModal from './EditorModal.vue';
import Field from './Field.vue';
import RunResult from './RunResult.vue';
import './editor.css';

const props = defineProps({
  title: { type: String, default: 'Apply changes?' },
  subject: { type: String, default: '' },
  plan: { type: Object, default: null },
  verdict: { type: Object, required: true },
  // Async function taking the chosen options and resolving to an interpretRun result.
  run: { type: Function, required: true },
  defaultKeepOld: { type: Boolean, default: false },
  defaultHealthTimeout: { type: Number, default: 60 },
});
defineEmits(['close', 'done']);

const step = ref('confirm');
const result = ref(null);
const note = ref('');
const keepOld = ref(props.defaultKeepOld);
const alwaysRecreate = ref(false);
const healthTimeout = ref(props.defaultHealthTimeout);

const highRisk = computed(() => (props.plan?.changes || []).filter((c) => c.risk === 'high'));
const healthError = computed(() => {
  if (props.verdict.mode !== 'recreate') return '';
  const n = Number(healthTimeout.value);
  return Number.isInteger(n) && n >= 1 && n <= 600 ? '' : 'Use 1 to 600 seconds.';
});

async function start() {
  if (step.value !== 'confirm') return;
  step.value = 'running';
  const options = { note: note.value.trim(), keepOld: keepOld.value && props.verdict.mode === 'recreate' };
  if (props.verdict.mode === 'recreate') options.healthTimeout = Number(healthTimeout.value);
  if (alwaysRecreate.value) options.mode = 'recreate';
  try {
    result.value = await props.run(options);
  } catch {
    result.value = { state: 'failed', title: 'The change failed', message: 'The request could not be completed.', reason: '', healthOutput: '', warnings: [], findings: [], ok: false };
  }
  step.value = 'result';
}
</script>
