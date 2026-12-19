<template>
  <div class="sf-page animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>
          Recycle Bin
          <span class="sf-bin-title-badges">
            <span v-if="loaded && !error" class="badge badge-dim">{{ plural(entries.length, 'entry', 'entries') }}</span>
            <span class="badge badge-dim">Kept {{ retentionDays }} days</span>
          </span>
        </h1>
        <p class="subtitle">
          Deleted containers, stacks, networks and volumes leave their definitions here so you can undo a mistake.
          Definitions and settings come back; files inside a deleted container and data inside a deleted volume are gone
          and are not restored.
        </p>
      </div>
      <div class="sf-row-actions">
        <button type="button" class="sf-btn" :disabled="loading" @click="load">
          {{ loading ? 'Loading…' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="sf-bin-callout" role="note">
      <strong>What is restored — and what is not:</strong>
      Restoring recreates the saved definition without overwriting anything with the same name.
      Containers keep their image, environment, ports and mounts, but files written only inside the container and
      anonymous volume contents are gone. Stacks restore their <code>docker-compose.yml</code> and <code>.env</code>
      stopped. Networks recreate without reattaching containers.
      <strong>Volumes are recreated empty with the same name, driver and labels — the data that was in them is gone.</strong>
    </div>

    <section class="sf-panel" aria-label="Deleted items">
      <div class="sf-bin-toolbar">
        <div class="sf-seg" role="group" aria-label="Filter by resource kind">
          <button
            v-for="f in BIN_KIND_FILTERS"
            :key="f.id"
            type="button"
            class="sf-seg-btn"
            :class="{ active: kindFilter === f.id }"
            :aria-pressed="kindFilter === f.id"
            @click="setKind(f.id)"
          >
            {{ f.label }}
          </button>
        </div>

        <label class="sf-check">
          <input v-model="includeRestored" type="checkbox" @change="load" />
          Include already restored
        </label>
      </div>

      <div v-if="outcome" class="sf-panel" style="margin-bottom: 0.85rem;" :aria-live="outcome.ok ? 'polite' : 'assertive'">
        <p class="sf-outcome" style="margin-top: 0;" :class="outcome.ok ? 'sf-outcome-ok' : 'sf-outcome-bad'" :role="outcome.ok ? 'status' : 'alert'">
          {{ outcome.message }}
        </p>
        <ul v-if="outcome.warnings && outcome.warnings.length" class="sf-bin-warnings">
          <li v-for="(w, i) in outcome.warnings" :key="i">{{ w }}</li>
        </ul>
        <div v-if="outcome.ok && (outcome.stackId || (outcome.kind === 'container' && outcome.id))" class="sf-bin-links">
          <router-link v-if="outcome.kind === 'stack'" to="/stacks" class="sf-bin-link">Open Stacks →</router-link>
          <router-link v-else-if="outcome.kind === 'container' && outcome.id" :to="`/containers/${encodeURIComponent(outcome.id)}`" class="sf-bin-link">
            Open container →
          </router-link>
        </div>
        <ErrorExplanation v-if="outcome.explanation" :explanation="outcome.explanation" />
      </div>

      <p v-if="loading && !loaded" class="sf-state" role="status">Loading recycle bin…</p>

      <div v-else-if="error" class="sf-state sf-state-error" role="alert">
        {{ error }}
        <button type="button" class="sf-btn" style="margin-left: 0.6rem;" @click="load">Try again</button>
      </div>

      <div v-else-if="!entries.length" class="sf-state">
        <template v-if="kindFilter !== 'all' || includeRestored">
          No matching entries in the recycle bin.
          <span v-if="kindFilter !== 'all'"> Try switching the kind filter back to All.</span>
        </template>
        <template v-else>
          The recycle bin is empty. Deleted containers, stacks, networks and volumes appear here for {{ retentionDays }} days.
        </template>
      </div>

      <div v-else class="sf-table-wrap">
        <table class="sf-table" aria-label="Deleted items in the recycle bin, newest first">
          <thead>
            <tr>
              <th scope="col">Item</th>
              <th scope="col">Size</th>
              <th scope="col">Deleted</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="entry in entries" :key="entry.id">
              <td>
                <div class="sf-bin-name-row">
                  <span class="badge badge-dim">{{ kindLabel(entry.kind) }}</span>
                  <strong>{{ entry.name }}</strong>
                  <span v-if="entry.node_id && isHubMode" class="badge badge-dim">{{ entry.node_id }}</span>
                  <span v-if="entry.restored_at" class="badge badge-success" :title="formatStamp(entry.restored_at)">
                    Restored {{ timeAgo(entry.restored_at) }}
                  </span>
                  <span v-if="entry.needs_admin && !entry.can_restore && !entry.restored_at" class="badge badge-warning">
                    Admin only
                  </span>
                </div>
                <div v-if="entry.summary" class="sf-bin-summary">{{ entry.summary }}</div>
                <div v-if="restoreNote(entry)" class="sf-bin-note">{{ restoreNote(entry) }}</div>
              </td>
              <td class="sf-bin-meta">{{ formatBinSize(entry.size_bytes) }}</td>
              <td class="sf-bin-meta">
                <span :title="formatStamp(entry.created_at)">{{ timeAgo(entry.created_at) }}</span>
                <span class="sf-bin-sub">by {{ entry.actor_name || 'system' }}</span>
                <span v-if="expiresInLabel(entry.expires_at)" class="sf-bin-sub" :title="formatStamp(entry.expires_at)">
                  {{ expiresInLabel(entry.expires_at) }}
                </span>
              </td>
              <td>
                <div class="sf-row-actions">
                  <button
                    v-if="canRestoreEntry(entry)"
                    type="button"
                    class="sf-btn sf-btn-primary"
                    @click="openRestore(entry)"
                  >
                    Restore…
                  </button>
                  <span v-else class="sf-muted" style="font-size: 0.78rem; align-self: center;">
                    {{ restoreBlockedReason(entry) }}
                  </span>
                  <button
                    v-if="canPurge"
                    type="button"
                    class="sf-btn"
                    @click="openPurge(entry)"
                  >
                    Purge
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <Teleport to="body">
      <div
        v-if="restoreTarget"
        class="sf-modal-backdrop"
        @mousedown.self="!busy && closeModals()"
        @keydown.esc="!busy && closeModals()"
      >
        <div ref="restoreDialog" class="sf-modal" role="dialog" aria-modal="true" aria-labelledby="sf-restore-title" tabindex="-1" @keydown="trapRestoreFocus">
          <h2 id="sf-restore-title">Restore {{ kindLabel(restoreTarget.kind).toLowerCase() }} “{{ restoreTarget.name }}”?</h2>
          <p>{{ restoreConfirmCopy(restoreTarget, startAfterRestore) }}</p>
          <div v-if="restoreTarget.kind === 'volume'" class="sf-prune-warn" role="note">
            <p style="margin: 0; color: var(--text-main);">
              <strong>Empty volume only:</strong> Only the volume name, driver and labels come back. Any data stored in it
              before deletion cannot be recovered.
            </p>
          </div>
          <label v-if="restoreTarget.kind === 'container'" class="sf-check">
            <input v-model="startAfterRestore" type="checkbox" :disabled="!canStart" />
            <span>
              Start container after restore
              <span v-if="!canStart" class="sf-muted"> (requires start permission)</span>
            </span>
          </label>
          <div class="sf-modal-actions">
            <button type="button" class="sf-btn" :disabled="busy" @click="closeModals">Cancel</button>
            <button type="button" class="sf-btn sf-btn-primary" :disabled="busy" @click="confirmRestore">
              {{ busy ? 'Restoring…' : 'Confirm restore' }}
            </button>
          </div>
        </div>
      </div>

      <div
        v-if="purgeTarget"
        class="sf-modal-backdrop"
        @mousedown.self="!busy && closeModals()"
        @keydown.esc="!busy && closeModals()"
      >
        <div ref="purgeDialog" class="sf-modal" role="dialog" aria-modal="true" aria-labelledby="sf-purge-title" tabindex="-1" @keydown="trapPurgeFocus">
          <h2 id="sf-purge-title">Purge “{{ purgeTarget.name }}”?</h2>
          <p>{{ purgeConfirmCopy(purgeTarget) }}</p>
          <div class="sf-modal-actions">
            <button type="button" class="sf-btn" :disabled="busy" @click="closeModals">Cancel</button>
            <button type="button" class="sf-btn sf-btn-danger" :disabled="busy" @click="confirmPurge">
              {{ busy ? 'Purging…' : 'Purge permanently' }}
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { plural, timeAgo } from '../_shared/format.js';
import { sharedState, showToast } from '../../utils/sharedState';
import {
  BIN_KIND_FILTERS,
  kindLabel,
  formatBinSize,
  expiresInLabel,
  restoreNote,
  restoreConfirmCopy,
  purgeConfirmCopy,
  canStartAfterRestore,
  canPurgeRecycleBin,
  canRestoreEntry,
  restoreBlockedReason,
  fetchRecycleBin,
  restoreRecycleBinEntry,
  purgeRecycleBinEntry,
} from './recycleBin.js';
import ErrorExplanation from './ErrorExplanation.vue';
import { useModalFocus } from '../supply/useModalFocus.js';
import './safety.css';

const entries = ref([]);
const retentionDays = ref(30);
const serverCanPurge = ref(null);
const kindFilter = ref('all');
const includeRestored = ref(false);
const loading = ref(false);
const loaded = ref(false);
const error = ref('');

const restoreTarget = ref(null);
const startAfterRestore = ref(false);
const purgeTarget = ref(null);
const busy = ref(false);
const outcome = ref(null);
const restoreDialog = ref(null);
const purgeDialog = ref(null);

const { trapFocus: trapRestoreFocus } = useModalFocus(computed(() => !!restoreTarget.value), restoreDialog);
const { trapFocus: trapPurgeFocus } = useModalFocus(computed(() => !!purgeTarget.value), purgeDialog);

let loadSeq = 0;
let alive = true;

const isHubMode = computed(() => sharedState.deploymentMode === 'hub');
const canStart = computed(() => canStartAfterRestore(sharedState.currentUser, sharedState.envStartPermission));
const canPurge = computed(() => canPurgeRecycleBin(serverCanPurge.value, sharedState.currentUser));

const formatStamp = (ts) => {
  const t = Date.parse(ts);
  return Number.isNaN(t) ? '' : new Date(t).toLocaleString();
};

async function load() {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  const res = await fetchRecycleBin(api, {
    kind: kindFilter.value,
    includeRestored: includeRestored.value,
  });
  if (!alive || seq !== loadSeq) return;
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    loaded.value = true;
    return;
  }
  const data = res.data || {};
  entries.value = data.entries || [];
  if (typeof data.retention_days === 'number' && data.retention_days > 0) {
    retentionDays.value = data.retention_days;
  }
  serverCanPurge.value = typeof data.can_purge === 'boolean' ? data.can_purge : null;
  loaded.value = true;
}

function setKind(kind) {
  if (kindFilter.value === kind) return;
  kindFilter.value = kind;
  load();
}

function openRestore(entry) {
  restoreTarget.value = entry;
  purgeTarget.value = null;
  startAfterRestore.value = false;
}

function openPurge(entry) {
  purgeTarget.value = entry;
  restoreTarget.value = null;
}

function closeModals() {
  restoreTarget.value = null;
  purgeTarget.value = null;
  startAfterRestore.value = false;
}

async function confirmRestore() {
  if (!restoreTarget.value) return;
  const target = restoreTarget.value;
  const shouldStart = target.kind === 'container' && canStart.value && startAfterRestore.value;
  busy.value = true;
  outcome.value = null;
  const res = await restoreRecycleBinEntry(api, target, shouldStart);
  if (!alive) return;
  busy.value = false;
  closeModals();
  outcome.value = res;
  if (res.ok) {
    showToast('Restored', res.message, 'success');
  } else {
    showToast('Restore failed', res.message, 'error');
  }
  await load();
}

async function confirmPurge() {
  if (!purgeTarget.value) return;
  const target = purgeTarget.value;
  busy.value = true;
  outcome.value = null;
  const res = await purgeRecycleBinEntry(api, target);
  if (!alive) return;
  busy.value = false;
  closeModals();
  outcome.value = { ok: res.ok, message: res.message, warnings: [], explanation: null };
  if (res.ok) {
    showToast('Purged', `${target.name} removed from the recycle bin.`, 'success');
  } else {
    showToast('Purge failed', res.message, 'error');
  }
  await load();
}

function onGlobalKeydown(event) {
  if (event.key === 'Escape' && !busy.value && (restoreTarget.value || purgeTarget.value)) {
    closeModals();
  }
}

onMounted(() => {
  window.addEventListener('keydown', onGlobalKeydown);
  load();
});

onBeforeUnmount(() => {
  alive = false;
  window.removeEventListener('keydown', onGlobalKeydown);
});
</script>
