<template>
  <div class="ce-page animate-fade-in">
    <header class="page-header glass">
      <div class="header-left">
        <router-link :to="`/containers/${containerId}`" class="ce-muted" style="text-decoration: none">← Back to the container</router-link>
        <h1>Edit {{ displayName }}</h1>
        <p v-if="info" class="ce-title-sub">
          <span class="badge" :class="info.state === 'running' ? 'badge-success' : 'badge-dim'">{{ info.state || 'unknown' }}</span>
          <code>{{ info.image }}</code>
          <span v-if="info.compose_project" class="badge badge-warning">Compose project: {{ info.compose_project }}</span>
        </p>
      </div>
      <div class="ce-header-actions">
        <button type="button" class="ce-btn ce-btn-secondary" :disabled="!ready || readOnly" @click="dialog = 'import'">Import docker run</button>
        <button type="button" class="ce-btn ce-btn-secondary" :disabled="!ready" @click="dialog = 'compose'">Export compose</button>
        <button type="button" class="ce-btn ce-btn-secondary" :disabled="!ready" @click="dialog = 'history'">History</button>
        <button type="button" class="ce-btn ce-btn-secondary" :disabled="!ready || readOnly" :title="duplicateHint" @click="dialog = 'duplicate'">Duplicate…</button>
        <button type="button" class="ce-btn ce-btn-secondary" :disabled="!ready || readOnly || editor.dirty.value" :title="editor.dirty.value ? 'Apply or discard your changes first' : ''" @click="dialog = 'rename'">Rename…</button>
      </div>
    </header>

    <div v-if="state.loading" role="status" aria-label="Loading the container" class="ce-rows">
      <div class="ce-skeleton"></div>
      <div class="ce-skeleton"></div>
      <div class="ce-skeleton"></div>
    </div>

    <div v-else-if="state.loadError" class="ce-card" role="alert" style="text-align: center">
      <h2 style="justify-content: center">{{ loadErrorTitle }}</h2>
      <p class="ce-muted">{{ state.loadError }}</p>
      <div class="ce-header-actions" style="justify-content: center; margin-top: 1rem">
        <button v-if="state.loadStatus !== 501 && state.loadStatus !== 403 && state.loadStatus !== 404" type="button" class="ce-btn ce-btn-secondary" @click="editor.load()">Try again</button>
        <router-link to="/containers" class="ce-btn ce-btn-primary">Back to containers</router-link>
      </div>
    </div>

    <template v-else-if="state.form">
      <div v-if="info.platform" class="ce-banner ce-banner-info" role="note">
        <strong>The LightHouse platform container</strong>
        It is shown read-only. The platform cannot be edited, duplicated or renamed from itself.
      </div>
      <div v-for="note in notes" :key="note.key" class="ce-banner" :class="note.severity === 'block' ? 'ce-banner-warn' : 'ce-banner-info'" role="note">
        {{ note.message }}
      </div>

      <div class="ce-layout">
        <div class="ce-main">
          <nav class="ce-nav" aria-label="Form sections">
            <button v-for="section in SECTIONS" :key="section.id" type="button" class="ce-nav-item" @click="goTo(section.id)">
              {{ section.label }}
              <span v-if="counts[section.id]" class="ce-nav-count" :aria-label="`${counts[section.id]} changes`">{{ counts[section.id] }}</span>
            </button>
          </nav>

          <fieldset class="ce-form" :disabled="readOnly">
            <legend class="ce-sr-only">Container settings</legend>
            <BasicsSection />
            <EnvSection />
            <PortsSection />
            <MountsSection />
            <NetworksSection />
            <LabelsSection />
            <HealthSection />
            <ResourcesSection />
            <LoggingSection />
            <SecuritySection />
          </fieldset>
        </div>

        <ChangesPanel
          v-model:accept-anonymous-loss="state.options.acceptAnonymousLoss"
          v-model:force="state.force"
          :plan="state.plan"
          :planning="state.planning"
          :plan-current="editor.planCurrent.value"
          :plan-error="state.planError"
          :verdict="editor.verdict.value"
          :problems="problems"
          :dangers="editor.dangers.value"
          :dirty="editor.dirty.value"
          :can-apply="editor.canApply.value"
          :read-only="readOnly"
          :info="info"
          @apply="dialog = 'apply'"
          @reset="editor.reset()"
        />
      </div>
    </template>

    <ApplyDialog
      v-if="dialog === 'apply'"
      :title="`Apply changes to ${displayName}?`"
      :subject="displayName"
      :plan="state.plan"
      :verdict="editor.verdict.value"
      :run="runApply"
      :default-keep-old="state.options.keepOld"
      :default-health-timeout="state.options.healthTimeout"
      @close="finishApply"
      @done="openAfterApply"
    />
    <HistoryDrawer
      v-if="dialog === 'history'"
      :container-id="containerId"
      :container-name="displayName"
      @close="dialog = ''"
      @reverted="afterRevert"
    />
    <DuplicateDialog
      v-if="dialog === 'duplicate'"
      :container="{ id: containerId, name: displayName }"
      :spec="duplicateSpec"
      @close="dialog = ''"
      @created="openCopy"
    />
    <RenameDialog
      v-if="dialog === 'rename'"
      :container="{ id: containerId, name: displayName }"
      @close="dialog = ''"
      @renamed="afterRename"
    />
    <ComposeModal v-if="dialog === 'compose'" :container="{ id: containerId, name: displayName }" @close="dialog = ''" />
    <ImportRunModal v-if="dialog === 'import'" :current-name="displayName" @close="dialog = ''" @import="importCommand" />
  </div>
</template>

<script setup>
// The container editor: a sectioned form, a live Changes panel that asks the
// server what applying the form would do, and the dialogs around it (apply with
// health gate and rollback, history, duplicate, rename, compose export, import
// of a `docker run` command).
import { computed, onBeforeUnmount, onMounted, provide, reactive, ref, watch } from 'vue';
import { onBeforeRouteLeave, onBeforeRouteUpdate, useRoute, useRouter } from 'vue-router';
import { fetchContainers } from '../../composables/useContainers';
import { showToast } from '../../utils/sharedState';
import { confirmDialog } from '../../components/ui/useConfirm.js';
import ApplyDialog from './ApplyDialog.vue';
import ChangesPanel from './ChangesPanel.vue';
import ComposeModal from './ComposeModal.vue';
import DuplicateDialog from './DuplicateDialog.vue';
import HistoryDrawer from './HistoryDrawer.vue';
import ImportRunModal from './ImportRunModal.vue';
import RenameDialog from './RenameDialog.vue';
import BasicsSection from './sections/BasicsSection.vue';
import EnvSection from './sections/EnvSection.vue';
import HealthSection from './sections/HealthSection.vue';
import LabelsSection from './sections/LabelsSection.vue';
import LoggingSection from './sections/LoggingSection.vue';
import MountsSection from './sections/MountsSection.vue';
import NetworksSection from './sections/NetworksSection.vue';
import PortsSection from './sections/PortsSection.vue';
import ResourcesSection from './sections/ResourcesSection.vue';
import SecuritySection from './sections/SecuritySection.vue';
import { SECTIONS, sectionCounts } from './editorChanges.js';
import { EDITOR_KEY } from './editorContext.js';
import { useContainerEditor } from './useContainerEditor.js';
import './editor.css';

const route = useRoute();
const router = useRouter();
const containerId = computed(() => String(route.params.id || ''));

const editor = useContainerEditor(() => containerId.value);
const state = editor.state;

const dialog = ref('');
const info = computed(() => state.info);
const ready = computed(() => !!state.form);
const readOnly = computed(() => !editor.editable.value);
const displayName = computed(() => state.info?.name || containerId.value);
const duplicateSpec = computed(() => (editor.dirty.value && editor.problemCount.value === 0 ? editor.draft.value : null));
const duplicateHint = computed(() => (duplicateSpec.value ? 'The copy includes your unsaved changes' : ''));

provide(EDITOR_KEY, reactive({
  form: computed(() => state.form),
  errors: editor.errors,
  readOnly,
  canDanger: computed(() => !!state.info?.can_edit_dangerous),
  baseline: computed(() => state.baseline),
}));

const problems = computed(() => Object.entries(editor.errors.value).map(([path, message]) => ({ path, message })));
const counts = computed(() => (editor.planCurrent.value ? sectionCounts(state.plan?.changes) : {}));

// What the server knows is in the way of a recreate, said up front. The
// anonymous-volume note is reworded: the Changes panel has the checkbox for it.
const notes = computed(() => {
  const list = [];
  for (const finding of state.info?.findings || []) {
    if (finding.code === 'platform') continue;
    if (finding.code === 'anonymous_volumes') {
      const where = (state.info.anonymous_volumes || []).map((v) => v.target).join(', ');
      list.push({ key: finding.code, severity: 'block', message: `This container has anonymous volumes (${where}). Their data is not carried over to a new container: mount a named volume there first, or choose to leave it behind when you apply.` });
    } else {
      list.push({ key: `${finding.code}-${finding.message}`, severity: finding.severity, message: finding.message });
    }
  }
  return list;
});

const LOAD_ERROR_TITLES = {
  404: 'Container not found',
  403: 'You cannot edit this container',
  501: 'Remote containers cannot be edited yet',
};
const loadErrorTitle = computed(() => LOAD_ERROR_TITLES[state.loadStatus] || 'The container could not be loaded');

function goTo(sectionId) {
  const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  document.getElementById(`section-${sectionId}`)?.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'start' });
}

// ─── apply ───────────────────────────────────────────────────────────────────

let lastResult = null;
let leaving = false;

async function runApply(options) {
  lastResult = await editor.apply(options);
  return lastResult;
}

// finishApply runs when the apply dialog is closed. A change that went through
// reloads the container (a recreate gives it a new id); anything else keeps the
// form and checks it again against the container as it is now.
async function finishApply() {
  dialog.value = '';
  const result = lastResult;
  lastResult = null;
  if (!result) return;
  if (!result.ok) {
    editor.replan();
    return;
  }
  fetchContainers();
  if (result.newId) {
    leaving = true;
    await router.replace(`/containers/${result.newId}/edit`);
    leaving = false;
    return;
  }
  showToast('Updated', result.message || `${displayName.value} was updated`, 'success');
  await editor.load();
}

function openAfterApply(result) {
  dialog.value = '';
  lastResult = null;
  fetchContainers();
  leaving = true;
  router.push(`/containers/${result.newId || containerId.value}`);
}

function afterRevert(result, next) {
  dialog.value = '';
  fetchContainers();
  if (next === 'open') {
    leaving = true;
    router.push(`/containers/${result.newId || containerId.value}`);
    return;
  }
  showToast('Reverted', result.message || 'The configuration was restored', 'success');
  if (result.newId && result.newId !== containerId.value) {
    leaving = true;
    router.replace(`/containers/${result.newId}/edit`).finally(() => { leaving = false; });
  } else editor.load();
}

function openCopy(result) {
  dialog.value = '';
  fetchContainers();
  leaving = true;
  router.push(`/containers/${result.newId}`);
}

async function afterRename(newName) {
  dialog.value = '';
  fetchContainers();
  showToast('Renamed', `The container is now called ${newName}`, 'success');
  await editor.load();
}

function importCommand(spec) {
  dialog.value = '';
  editor.importSpec(spec);
  showToast('Imported', 'The settings were loaded into the form. Review the changes before applying.', 'success');
}

// ─── lifecycle ───────────────────────────────────────────────────────────────

const warnBeforeUnload = (event) => {
  if (editor.dirty.value) {
    event.preventDefault();
    event.returnValue = '';
  }
};

function confirmLeave() {
  if (leaving || !editor.dirty.value) return true;
  return confirmDialog({
    title: 'Leave without applying?',
    message: 'You have changes that are not applied. They will be lost if you leave this page.',
    confirmText: 'Leave',
    cancelText: 'Keep editing',
    variant: 'warning',
  });
}

onBeforeRouteLeave(confirmLeave);

// Moving to another container reuses this page (only the route parameter
// changes), so the unapplied edits would be dropped by the reload without this.
onBeforeRouteUpdate((to, from) => (to.params.id === from.params.id ? true : confirmLeave()));

// The route param is empty while the page is being left; nothing to load then.
watch(containerId, (id) => {
  if (id) editor.load();
});

onMounted(() => {
  editor.load();
  window.addEventListener('beforeunload', warnBeforeUnload);
});

onBeforeUnmount(() => {
  editor.stop();
  window.removeEventListener('beforeunload', warnBeforeUnload);
});
</script>
