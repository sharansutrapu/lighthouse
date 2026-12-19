<template>
  <EditorModal title="Import from docker run" size="lg" :busy="parsing" @close="$emit('close')">
    <p class="ce-muted">
      Paste a <code>docker run</code> command to replace this container's settings with the ones it describes. The text is only
      read, never executed. Your container keeps its name, and nothing changes until you apply it.
    </p>

    <Field label="docker run command" :error="error" v-slot="{ id, describedby, invalid }">
      <textarea
        :id="id"
        v-model="command"
        class="ce-input ce-mono"
        rows="6"
        spellcheck="false"
        autocomplete="off"
        data-autofocus
        placeholder="docker run -d --name web -p 8080:80 -e LOG_LEVEL=info nginx:1.27"
        :aria-describedby="describedby"
        :aria-invalid="invalid ? 'true' : undefined"
      ></textarea>
    </Field>

    <div v-if="parsed" class="ce-result">
      <div class="ce-banner ce-banner-ok">
        <strong>Understood</strong>
        Image <code>{{ parsed.spec.image }}</code>, {{ plural((parsed.spec.env || []).length, 'variable') }},
        {{ plural((parsed.spec.ports || []).length, 'published port') }}, {{ plural((parsed.spec.mounts || []).length, 'mount') }}.
        <template v-if="parsed.spec.name && parsed.spec.name !== currentName">
          The name <code>{{ parsed.spec.name }}</code> is ignored; use Rename or Duplicate to use it.
        </template>
      </div>
      <ul v-if="parsed.warnings.length" class="ce-findings" aria-label="Notes about the command">
        <li v-for="warning in parsed.warnings" :key="warning" class="ce-finding">
          <span class="badge badge-warning">note</span>
          <span>{{ warning }}</span>
        </li>
      </ul>
      <p class="ce-hint">
        Settings that the command does not mention go back to Docker's defaults, so networks, labels and limits the
        container has now may show up as removals in the Changes panel.
      </p>
    </div>

    <template #footer>
      <button type="button" class="ce-btn ce-btn-secondary" @click="$emit('close')">Cancel</button>
      <button type="button" class="ce-btn ce-btn-secondary" :disabled="parsing || !command.trim()" @click="parse">
        {{ parsing ? 'Reading…' : 'Read the command' }}
      </button>
      <button type="button" class="ce-btn ce-btn-primary" :disabled="!parsed || parsing" @click="$emit('import', parsed.spec)">
        Use these settings
      </button>
    </template>
  </EditorModal>
</template>

<script setup>
// Turns a pasted `docker run` command into container settings. Parsing happens
// on the server; this only shows what it understood and what it ignored.
import { ref, watch } from 'vue';
import { plural } from '../_shared/format.js';
import { editorApi } from './editorApi.js';
import EditorModal from './EditorModal.vue';
import Field from './Field.vue';
import './editor.css';

const props = defineProps({
  currentName: { type: String, default: '' },
  api: { type: Object, default: () => editorApi },
});
defineEmits(['close', 'import']);

const command = ref('');
const parsing = ref(false);
const error = ref('');
const parsed = ref(null);

// A changed command invalidates what was understood from the old one.
watch(command, () => {
  parsed.value = null;
  error.value = '';
});

async function parse() {
  parsing.value = true;
  error.value = '';
  parsed.value = null;
  const res = await props.api.parseRun(command.value);
  parsing.value = false;
  if (res.ok && res.data?.spec) parsed.value = { spec: res.data.spec, warnings: res.data.warnings || [] };
  else error.value = res.error || 'The command could not be read.';
}
</script>
