<template>
  <EditorModal :title="`Compose service for ${container.name}`" size="lg" @close="$emit('close')">
    <div v-if="loading" class="ce-skeleton" role="status" aria-label="Preparing the compose file"></div>

    <div v-else-if="error" class="ce-banner ce-banner-error" role="alert">
      <strong>The compose file could not be created</strong>
      {{ error }}
    </div>

    <template v-else>
      <p v-if="copyError" class="ce-error" role="alert">{{ copyError }}</p>
      <ul v-if="warnings.length" class="ce-findings" aria-label="Notes about the export">
        <li v-for="warning in warnings" :key="warning" class="ce-finding">
          <span class="badge badge-warning">note</span>
          <span>{{ warning }}</span>
        </li>
      </ul>
      <pre class="ce-pre" tabindex="0" aria-label="Compose file">{{ yaml }}</pre>
    </template>

    <template #footer>
      <span v-if="copied" class="ce-muted" role="status">Copied to the clipboard.</span>
      <button type="button" class="ce-btn ce-btn-secondary" :disabled="!yaml" @click="download">Download</button>
      <button type="button" class="ce-btn ce-btn-secondary" :disabled="!yaml" @click="copy">Copy</button>
      <button type="button" class="ce-btn ce-btn-primary" data-autofocus @click="$emit('close')">Close</button>
    </template>
  </EditorModal>
</template>

<script setup>
// The container as a Compose service. Secrets are replaced by ${NAME}
// placeholders on the server, so the file is safe to keep in version control.
import { onBeforeUnmount, onMounted, ref } from 'vue';
import { editorApi } from './editorApi.js';
import EditorModal from './EditorModal.vue';
import './editor.css';

const props = defineProps({
  container: { type: Object, required: true },
  api: { type: Object, default: () => editorApi },
});
defineEmits(['close']);

const loading = ref(true);
const error = ref('');
const copyError = ref('');
const yaml = ref('');
const service = ref('');
const warnings = ref([]);
const copied = ref(false);
let copiedTimer = null;

onMounted(async () => {
  const res = await props.api.compose(props.container.id);
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  yaml.value = res.data?.yaml || '';
  service.value = res.data?.service || props.container.name;
  warnings.value = Array.isArray(res.data?.warnings) ? res.data.warnings : [];
});

onBeforeUnmount(() => clearTimeout(copiedTimer));

async function copy() {
  copyError.value = '';
  try {
    await navigator.clipboard.writeText(yaml.value);
    copied.value = true;
    clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => { copied.value = false; }, 2500);
  } catch {
    copyError.value = 'The clipboard is not available here. Select the text and copy it by hand.';
  }
}

function download() {
  const url = URL.createObjectURL(new Blob([yaml.value], { type: 'text/yaml' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `${service.value || 'service'}.compose.yaml`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Some browsers start the download after the click returns.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
</script>
