<template>
  <EditorModal :title="step === 'result' ? 'Duplicate container' : `Duplicate ${container.name}`" :busy="step === 'running'" @close="$emit('close')">
    <form v-if="step === 'form'" id="ce-duplicate-form" class="ce-result" @submit.prevent="submit">
      <p class="ce-muted">
        Creates a copy of <strong>{{ container.name }}</strong> with the same image, settings, volumes and networks. The original is not touched.
      </p>
      <p v-if="spec" class="ce-hint">The copy is created with the changes currently in the editor, which are not applied to this container.</p>
      <Field label="Name of the copy" required :error="nameError" hint="Letters, digits, underscores, dots and dashes." v-slot="{ id, describedby, invalid }">
        <input
          :id="id"
          v-model="name"
          class="ce-input"
          type="text"
          maxlength="128"
          autocomplete="off"
          spellcheck="false"
          data-autofocus
          :aria-describedby="describedby"
          :aria-invalid="invalid ? 'true' : undefined"
        />
      </Field>
      <label v-if="!spec" class="ce-check">
        <input v-model="dropPorts" type="checkbox" />
        <span>Do not publish the original's host ports on the copy. Two containers cannot use the same host port.</span>
      </label>
      <label class="ce-check">
        <input v-model="start" type="checkbox" />
        <span>Start the copy right away.</span>
      </label>
      <p class="ce-hint">The copy shares the original's volumes and host folders. Running both at once can corrupt data that is not meant to be shared.</p>
    </form>

    <div v-else-if="step === 'running'" class="ce-progress">
      <span class="ce-spinner ce-spinner-lg" role="status" aria-label="Working"></span>
      <strong>Creating the copy…</strong>
    </div>

    <RunResult v-else-if="result" :result="result" :subject="container.name" />

    <template #footer>
      <template v-if="step === 'form'">
        <button type="button" class="ce-btn ce-btn-secondary" @click="$emit('close')">Cancel</button>
        <button type="submit" form="ce-duplicate-form" class="ce-btn ce-btn-primary" :disabled="!!nameError">Create copy</button>
      </template>
      <template v-else-if="step === 'result'">
        <button type="button" class="ce-btn ce-btn-secondary" data-autofocus @click="$emit('close')">
          {{ result && result.ok ? 'Close' : 'Back' }}
        </button>
        <button v-if="result && result.ok && result.newId" type="button" class="ce-btn ce-btn-primary" @click="$emit('created', result)">
          Open the copy
        </button>
      </template>
    </template>
  </EditorModal>
</template>

<script setup>
// Duplicate a container under a new name, optionally with a spec that already
// carries changes (when opened from the editor).
import { computed, ref } from 'vue';
import { editorApi } from './editorApi.js';
import { interpretRun } from './editorChanges.js';
import { validateContainerName } from './editorValidate.js';
import EditorModal from './EditorModal.vue';
import Field from './Field.vue';
import RunResult from './RunResult.vue';
import './editor.css';

const props = defineProps({
  container: { type: Object, required: true },
  // The edited spec to copy; without it the copy has the original's settings.
  spec: { type: Object, default: null },
  api: { type: Object, default: () => editorApi },
});
defineEmits(['close', 'created']);

const step = ref('form');
const result = ref(null);
const name = ref(`${props.container.name}-copy`.slice(0, 128));
const start = ref(false);
const dropPorts = ref(true);

const nameError = computed(() => validateContainerName(name.value));

async function submit() {
  if (step.value !== 'form') return;
  if (nameError.value) return;
  step.value = 'running';
  let spec = props.spec;
  if (!spec && dropPorts.value) {
    const loaded = await props.api.getSpec(props.container.id);
    if (!loaded.ok) {
      result.value = interpretRun(loaded);
      step.value = 'result';
      return;
    }
    spec = { ...loaded.data.spec, ports: [], publish_all_ports: false };
  }
  const res = await props.api.duplicate(props.container.id, name.value.trim(), { spec, start: start.value });
  result.value = interpretRun(res);
  step.value = 'result';
}
</script>
