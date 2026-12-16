<template>
  <EditorModal title="History" drawer @close="$emit('close')">
    <p class="ce-muted">
      Every applied change is saved with the configuration it produced. Reverting recreates the container with that
      configuration, with the same checks and safeguards as any other edit.
    </p>

    <div v-if="loading" class="ce-skeleton" role="status" aria-label="Loading the history"></div>

    <div v-else-if="error" class="ce-banner ce-banner-error">
      <strong>The history could not be loaded</strong>
      {{ error }}
      <div style="margin-top: 0.5rem"><button type="button" class="ce-btn ce-btn-secondary ce-btn-sm" @click="load">Try again</button></div>
    </div>

    <p v-else-if="revisions.length === 0" class="ce-empty">No edits have been recorded for this container yet.</p>

    <ol v-else class="ce-history">
      <li v-for="revision in revisions" :key="revision.id" class="ce-revision">
        <div class="ce-revision-head">
          <strong>{{ revisionTitle(revision) }}</strong>
          <span class="ce-revision-meta">{{ timeAgo(revision.created_at) }} · {{ revision.actor_name || 'unknown' }}</span>
        </div>
        <p v-if="revision.note" class="ce-revision-note">{{ revision.note }}</p>
        <p class="ce-hint">{{ revisionSummary(revision) }} · image <code>{{ revision.image }}</code></p>
        <div>
          <button type="button" class="ce-btn ce-btn-secondary ce-btn-sm" :disabled="checking !== 0" @click="preview(revision)">
            {{ checking === revision.id ? 'Checking…' : 'Revert to this' }}
          </button>
        </div>
        <p v-if="notice && notice.id === revision.id" class="ce-error" role="alert">{{ notice.message }}</p>
      </li>
    </ol>
  </EditorModal>

  <ApplyDialog
    v-if="pending"
    :title="`Revert to the configuration saved ${timeAgo(pending.revision.created_at)}?`"
    :subject="containerName"
    :plan="pending.plan"
    :verdict="pending.verdict"
    :run="runRevert"
    @close="closeRevert"
    @done="(result) => $emit('reverted', result, 'open')"
  />
</template>

<script setup>
// The container's saved configurations. A revision is previewed with a dry run
// (the same plan the editor shows) before it is reverted.
import { onMounted, ref } from 'vue';
import { timeAgo } from '../_shared/format.js';
import { editorApi } from './editorApi.js';
import { interpretPlanError, interpretRun, planVerdict, revisionSummary, revisionTitle } from './editorChanges.js';
import ApplyDialog from './ApplyDialog.vue';
import EditorModal from './EditorModal.vue';
import './editor.css';

const props = defineProps({
  containerId: { type: String, required: true },
  containerName: { type: String, default: '' },
  api: { type: Object, default: () => editorApi },
});
// `reverted` carries the result and what to do next: 'open' the container, or
// 'stay' in the editor (which has to reload, the container may have a new id).
const emit = defineEmits(['close', 'reverted']);

const loading = ref(true);
const error = ref('');
const revisions = ref([]);
const checking = ref(0);
const notice = ref(null);
const pending = ref(null);
let lastResult = null;

async function load() {
  loading.value = true;
  error.value = '';
  const res = await props.api.history(props.containerId);
  loading.value = false;
  if (res.ok) revisions.value = Array.isArray(res.data) ? res.data : [];
  else error.value = res.error;
}

async function preview(revision) {
  checking.value = revision.id;
  notice.value = null;
  const res = await props.api.previewRevert(props.containerId, revision.id);
  checking.value = 0;
  if (!res.ok) {
    notice.value = { id: revision.id, message: interpretPlanError(res).message };
    return;
  }
  const plan = res.data;
  const verdict = planVerdict(plan);
  if (verdict.mode === 'none') {
    notice.value = { id: revision.id, message: 'This is identical to the current configuration: there is nothing to revert.' };
  } else if (verdict.blocked) {
    notice.value = { id: revision.id, message: verdict.blockers[0].message };
  } else {
    pending.value = { revision, plan, verdict };
  }
}

const runRevert = async (options) => {
  lastResult = interpretRun(await props.api.revert(props.containerId, pending.value.revision.id, options));
  return lastResult;
};

// Closing the dialog after a revert that went through hands control back to the
// editor, which reloads: a recreated container has a new id.
function closeRevert() {
  const result = lastResult;
  pending.value = null;
  lastResult = null;
  if (result?.ok) emit('reverted', result, 'stay');
}

onMounted(load);
</script>
