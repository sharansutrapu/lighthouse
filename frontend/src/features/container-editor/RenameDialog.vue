<template>
  <EditorModal :title="step === 'result' ? 'Rename container' : `Rename ${container.name}`" :busy="step === 'running'" @close="dismiss">
    <form v-if="step === 'form'" id="ce-rename-form" class="ce-result" @submit.prevent="submit">
      <p class="ce-muted">The container keeps running: it is renamed in place, not restarted or recreated.</p>
      <Field label="New name" required :error="nameError" hint="Letters, digits, underscores, dots and dashes." v-slot="{ id, describedby, invalid }">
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
      <p class="ce-hint">Other containers, proxies or scripts that reach this one as <code>{{ container.name }}</code> will need the new name.</p>
    </form>

    <div v-else-if="step === 'running'" class="ce-progress">
      <span class="ce-spinner ce-spinner-lg" role="status" aria-label="Working"></span>
      <strong>Renaming…</strong>
    </div>

    <RunResult v-else-if="result" :result="result" :subject="container.name" />

    <template #footer>
      <template v-if="step === 'form'">
        <button type="button" class="ce-btn ce-btn-secondary" @click="dismiss">Cancel</button>
        <button type="submit" form="ce-rename-form" class="ce-btn ce-btn-primary" :disabled="!!nameError || unchanged">Rename</button>
      </template>
      <template v-else-if="step === 'result'">
        <button type="button" class="ce-btn ce-btn-secondary" data-autofocus @click="dismiss">
          {{ result && result.ok ? 'Done' : 'Back' }}
        </button>
      </template>
    </template>
  </EditorModal>
</template>

<script setup>
// Rename a container with Docker's rename: no recreate, no restart.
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
  api: { type: Object, default: () => editorApi },
});
const emit = defineEmits(['close', 'renamed']);

const step = ref('form');
const result = ref(null);
const name = ref(props.container.name);

// However the dialog is dismissed after a rename that went through (Escape, the
// close button), the page has to learn about the new name.
function dismiss() {
  if (step.value === 'result' && result.value?.ok) emit('renamed', name.value.trim());
  else emit('close');
}

const unchanged = computed(() => name.value.trim() === props.container.name);
const nameError = computed(() => (unchanged.value ? '' : validateContainerName(name.value)));

async function submit() {
  if (step.value !== 'form' || nameError.value || unchanged.value) return;
  step.value = 'running';
  result.value = interpretRun(await props.api.rename(props.container.id, name.value.trim()));
  step.value = 'result';
}
</script>
