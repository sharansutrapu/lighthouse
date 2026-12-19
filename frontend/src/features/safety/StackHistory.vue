<template>
  <section class="sf-panel" aria-labelledby="sf-history-title">
    <div class="sf-head">
      <h3 id="sf-history-title" class="sf-title">
        History
        <span v-if="revisions.length" class="badge badge-dim">{{ plural(revisions.length, 'revision') }}</span>
      </h3>
      <button type="button" class="sf-btn" :disabled="loading" @click="load">{{ loading ? 'Loading…' : 'Refresh' }}</button>
    </div>
    <p class="sf-hint">
      Every create, save and deploy is kept. Compare any revision with the one before it or with what is stored now,
      and restore an earlier one as a new revision.
    </p>

    <p v-if="loading && !revisions.length" class="sf-state" role="status">Loading history…</p>
    <p v-else-if="error" class="sf-state sf-state-error" role="alert">
      {{ error }}
      <button type="button" class="sf-btn" @click="load">Try again</button>
    </p>
    <p v-else-if="!revisions.length" class="sf-state">No revisions yet. Saving this stack starts its history.</p>

    <div v-else class="sf-history">
      <ul class="sf-revlist" aria-label="Revisions, newest first">
        <li v-for="rev in revisions" :key="rev.revision">
          <button
            type="button"
            class="sf-rev"
            :class="{ active: rev.revision === selected }"
            :aria-current="rev.revision === selected ? 'true' : undefined"
            @click="open(rev.revision)"
          >
            <span class="sf-rev-top">
              <strong>#{{ rev.revision }}</strong>
              <span v-if="marker(rev)" class="badge" :class="rev.running ? 'badge-success' : 'badge-dim'">{{ marker(rev) }}</span>
              <span v-if="rev.current" class="badge badge-dim">newest</span>
            </span>
            <span class="sf-rev-meta">{{ sourceLabel(rev.source) }} by {{ rev.actor_name || 'system' }} · {{ timeAgo(rev.created_at) }}</span>
            <span v-if="rev.note" class="sf-rev-note">{{ rev.note }}</span>
          </button>
        </li>
      </ul>

      <div class="sf-detail" aria-live="polite">
        <p v-if="detailLoading" class="sf-state" role="status">Loading revision…</p>
        <p v-else-if="detailError" class="sf-state sf-state-error" role="alert">{{ detailError }}</p>
        <template v-else-if="detail">
          <div class="sf-detail-head">
            <h4>
              Revision #{{ detail.revision }}
              <small>
                {{ sourceLabel(detail.source) }} by {{ detail.actor_name || 'system' }} · {{ timeAgo(detail.created_at) }}
                <template v-if="detail.deployed_at"> · deployed {{ timeAgo(detail.deployed_at) }}</template>
              </small>
            </h4>
            <div class="sf-seg" role="group" aria-label="Compare this revision with">
              <button type="button" class="sf-seg-btn" :class="{ active: against === 'previous' }" :aria-pressed="against === 'previous'" @click="setAgainst('previous')">
                Changes in this revision
              </button>
              <button type="button" class="sf-seg-btn" :class="{ active: against === 'current' }" :aria-pressed="against === 'current'" @click="setAgainst('current')">
                Compared with stored now
              </button>
            </div>
          </div>

          <div class="sf-tabs" role="group" aria-label="File to compare">
            <button type="button" class="sf-tab" :class="{ active: tab === 'compose' }" :aria-pressed="tab === 'compose'" @click="tab = 'compose'">docker-compose.yml</button>
            <button v-if="!detail.env_hidden" type="button" class="sf-tab" :class="{ active: tab === 'env' }" :aria-pressed="tab === 'env'" @click="tab = 'env'">.env</button>
          </div>
          <p v-if="detail.env_hidden" class="sf-hint">Environment values are visible to editors and administrators only.</p>

          <p class="sf-diff-summary">
            {{ diffSummary(activeDiff) }}
            <template v-if="against === 'current'"> — this is what restoring the revision would change right now.</template>
            <template v-else-if="detail.against === 'none'"> — the first revision has nothing before it.</template>
            <template v-else> — compared with revision #{{ detail.against_revision }}.</template>
          </p>
          <div v-if="rows.length" class="sf-diff-wrap">
            <table class="sf-diff">
              <caption class="sr-only">Line differences</caption>
              <tbody>
                <tr v-for="row in rows" :key="row.key" :class="'sf-diff-' + row.type">
                  <template v-if="row.type === 'hunk'">
                    <td colspan="4">{{ row.text }}</td>
                  </template>
                  <template v-else>
                    <td class="sf-ln">{{ row.old }}</td>
                    <td class="sf-ln">{{ row.new }}</td>
                    <td class="sf-sign">{{ row.sign }}</td>
                    <td>{{ row.text }}</td>
                  </template>
                </tr>
              </tbody>
            </table>
          </div>

          <p v-if="detail.current" class="sf-hint">This is the newest revision, so there is nothing to restore.</p>
          <div v-else-if="canEdit" class="sf-actions">
            <label class="sf-field">
              <span>Note (optional)</span>
              <input v-model="note" class="sf-input" maxlength="200" placeholder="Why are you going back?" />
            </label>
            <label v-if="canDeploy" class="sf-check">
              <input v-model="deployAfter" type="checkbox" /> Deploy after restoring
            </label>
            <button v-if="!confirming" type="button" class="sf-btn sf-btn-primary" :disabled="busy" @click="confirming = true">Restore this revision…</button>
            <template v-else>
              <p class="sf-confirm" role="alert">
                This replaces the stack definition (and the editor above) with revision #{{ detail.revision }} and saves it as a new revision.
                Unsaved edits in the editor are lost.<template v-if="deployAfter"> The stack is then deployed.</template>
              </p>
              <button type="button" class="sf-btn sf-btn-primary" :disabled="busy" @click="restore">{{ busy ? 'Restoring…' : 'Confirm restore' }}</button>
              <button type="button" class="sf-btn" :disabled="busy" @click="confirming = false">Cancel</button>
            </template>
          </div>
        </template>
        <p v-else class="sf-state">Select a revision to see what it changed.</p>

        <p v-if="outcome" class="sf-outcome" :class="outcome.ok ? 'sf-outcome-ok' : 'sf-outcome-bad'" role="status">{{ outcome.message }}</p>
        <ErrorExplanation v-if="outcome && outcome.explanation" :explanation="outcome.explanation" />
      </div>
    </div>
  </section>
</template>

<script setup>
import { ref, computed, watch } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo, plural } from '../_shared/format.js';
import { showToast, sharedState } from '../../utils/sharedState';
import { canEditStacks, canDeployStacks, sourceLabel, markerLabel, diffRows, diffSummary, rollbackNotice } from './stacks.js';
import ErrorExplanation from './ErrorExplanation.vue';
import './safety.css';

// The Stack Studio editor owns `stack`. After a restore this panel copies the
// restored content back into it so the editor shows what is now stored.
const props = defineProps({ stack: { type: Object, default: null } });

const revisions = ref([]);
const loading = ref(false);
const error = ref('');
const selected = ref(null);
const detail = ref(null);
const detailLoading = ref(false);
const detailError = ref('');
const against = ref('previous');
const tab = ref('compose');
const note = ref('');
const deployAfter = ref(false);
const confirming = ref(false);
const busy = ref(false);
const outcome = ref(null);

let loadSeq = 0;
let detailSeq = 0;

const canEdit = computed(() => canEditStacks(sharedState.currentUser));
const canDeploy = computed(() => canDeployStacks(sharedState.currentUser));
const activeDiff = computed(() => (detail.value ? (tab.value === 'env' && !detail.value.env_hidden ? detail.value.env_diff : detail.value.compose_diff) : null));
const rows = computed(() => diffRows(activeDiff.value));
const marker = (rev) => markerLabel(rev, props.stack && props.stack.status);

async function load() {
  if (!props.stack || !props.stack.id) return;
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  const res = await api(`/api/stacks/${encodeURIComponent(props.stack.id)}/revisions`);
  if (seq !== loadSeq) return;
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    revisions.value = [];
    detail.value = null;
    return;
  }
  revisions.value = (res.data && res.data.revisions) || [];
  const stillThere = revisions.value.some((r) => r.revision === selected.value);
  if (!stillThere) selected.value = revisions.value.length ? revisions.value[0].revision : null;
  if (selected.value !== null) await open(selected.value);
  else detail.value = null;
}

async function open(revision) {
  selected.value = revision;
  confirming.value = false;
  const seq = ++detailSeq;
  detailLoading.value = true;
  detailError.value = '';
  const res = await api(`/api/stacks/${encodeURIComponent(props.stack.id)}/revisions/${revision}?against=${against.value}`);
  if (seq !== detailSeq) return;
  detailLoading.value = false;
  if (!res.ok) {
    detail.value = null;
    detailError.value = res.error;
    return;
  }
  detail.value = res.data;
  if (res.data.env_hidden) tab.value = 'compose';
}

function setAgainst(mode) {
  if (against.value === mode || selected.value === null) return;
  against.value = mode;
  open(selected.value);
}

async function restore() {
  busy.value = true;
  outcome.value = null;
  const wantDeploy = deployAfter.value && canDeploy.value;
  const res = await api(`/api/stacks/${encodeURIComponent(props.stack.id)}/revisions/${selected.value}/rollback`, {
    method: 'POST',
    body: { deploy: wantDeploy, note: note.value.trim() },
  });
  busy.value = false;
  confirming.value = false;

  const data = res.data || {};
  if (data.stack) {
    Object.assign(props.stack, {
      compose_content: data.stack.compose_content,
      env_content: data.stack.env_content,
      status: data.stack.status,
      updated_at: data.stack.updated_at,
    });
  }
  if (data.revision || data.unchanged) {
    const message = rollbackNotice(data, wantDeploy);
    const deployFailed = wantDeploy && !res.ok;
    outcome.value = { ok: !deployFailed, message, explanation: deployFailed && data.deploy ? data.deploy.explanation : null };
    if (!deployFailed) showToast('Stack restored', message, 'success');
    note.value = '';
  } else {
    outcome.value = { ok: false, message: res.error, explanation: null };
  }
  await load();
}

// A different stack starts with a clean slate.
watch(
  () => props.stack && props.stack.id,
  () => {
    selected.value = null;
    detail.value = null;
    outcome.value = null;
    confirming.value = false;
    note.value = '';
  },
);

watch(() => [props.stack && props.stack.id, props.stack && props.stack.updated_at, props.stack && props.stack.status], load, { immediate: true });
</script>
