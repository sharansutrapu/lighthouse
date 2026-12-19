<template>
  <div class="au-stack">
    <div class="au-row between">
      <p class="au-dim au-grow">
        A maintenance window is a period during which alerts are muted, automation (rules and schedules) is held, and updates wait, for everything or for a subset of containers.
      </p>
      <div class="au-row">
        <button type="button" class="au-btn" :disabled="loading" @click="load">Refresh</button>
        <button v-if="isAdmin" type="button" class="au-btn au-btn-primary" @click="editor = { window: null }">New window</button>
      </div>
    </div>

    <div v-if="!isAdmin" class="au-callout info">
      <p>Only administrators can create or change maintenance windows. You see the ones in force right now that concern containers you can access.</p>
    </div>

    <p v-if="loading && !loaded" class="au-dim" role="status">Loading maintenance windows…</p>
    <div v-else-if="error && !loaded" class="au-callout bad" role="alert">
      <p>Could not load the maintenance windows: {{ error }}</p>
      <button type="button" class="au-btn au-btn-sm" style="margin-top: 0.5rem" @click="load">Try again</button>
    </div>
    <div v-else-if="!windows.length" class="au-card au-empty">
      <h3>{{ isAdmin ? 'No maintenance windows' : 'No maintenance in progress' }}</h3>
      <p v-if="isAdmin">Plan a window before a deployment or a database upgrade so that nobody is paged and no rule restarts things in the middle of it.</p>
      <p v-else>Nothing is on hold right now.</p>
      <button v-if="isAdmin" type="button" class="au-btn au-btn-primary" @click="editor = { window: null }">Create a window</button>
    </div>

    <div v-else class="au-stack">
      <div v-if="error" class="au-callout warn" role="alert">
        <p>Could not refresh the maintenance windows ({{ error }}). What you see may be out of date.</p>
      </div>
      <div class="au-stack" role="list" aria-label="Maintenance windows">
      <article v-for="w in windows" :key="w.id" class="au-card au-stack" :class="{ warn: state(w) === 'active' }" role="listitem">
        <div class="au-row between">
          <div class="au-row">
            <h3>{{ w.name }}</h3>
            <span class="au-chip badge" :class="STATE_CLASS[state(w)]">{{ STATE_LABEL[state(w)] }}</span>
          </div>
          <div v-if="isAdmin" class="au-row">
            <button v-if="state(w) !== 'ended'" type="button" class="au-btn au-btn-sm" @click="editor = { window: w }">Edit</button>
            <button type="button" class="au-btn au-btn-sm au-btn-danger" :disabled="busy === w.id" @click="confirmDelete = w">Delete</button>
          </div>
        </div>
        <p class="au-sentence">{{ scopeText(w) }}</p>
        <p class="au-dim" style="margin: 0">{{ whenText(w) }}</p>
        <div class="au-row">
          <span v-for="effect in windowEffects(w)" :key="effect" class="au-chip badge badge-dim">{{ effect }}</span>
        </div>
        <p v-if="w.banner" class="au-muted">“{{ w.banner }}”</p>
        <p v-if="isAdmin && w.created_by" class="au-muted">Created by {{ w.created_by }}</p>
      </article>
      </div>
    </div>

    <WindowEditor v-if="editor" :existing="editor.window" @close="editor = null" @saved="onSaved" />

    <ConfirmDialog v-if="confirmDelete" title="Delete this window?" confirm-label="Delete" danger :busy="confirmBusy" @cancel="confirmDelete = null" @confirm="doDelete">
      <p class="au-dim">Delete “{{ confirmDelete.name }}”? Alerts and automation return to normal straight away.</p>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import ConfirmDialog from './ConfirmDialog.vue';
import WindowEditor from './WindowEditor.vue';
import { browserTimezone, formatRunTime } from './cron.js';
import { windowEffects, windowScopeText, windowState } from './forms.js';

const props = defineProps({ isAdmin: { type: Boolean, default: false } });

const STATE_LABEL = { active: 'In force now', upcoming: 'Upcoming', recurring: 'Repeats', ended: 'Ended' };
const STATE_CLASS = { active: 'badge-warning', upcoming: 'badge-dim', recurring: 'badge-dim', ended: 'badge-dim' };

const windows = ref([]);
const loading = ref(true);
const loaded = ref(false);
const error = ref('');
const editor = ref(null);
const confirmDelete = ref(null);
const confirmBusy = ref(false);
const busy = ref(0);
let timer = null;
let loadSeq = 0;

const state = (w) => windowState(w);
const scopeText = (w) => windowScopeText(w);

function whenText(w) {
  if (w.recurring) {
    const next = w.next_start && !w.active_now ? ` · next ${formatRunTime(w.next_start, w.timezone)}` : '';
    const until = w.active_now && w.active_until ? ` · in force until ${formatRunTime(w.active_until, w.timezone)}` : '';
    return `${w.description || w.cron_expr} (${w.timezone}) for ${w.duration_minutes} minutes${next}${until}`;
  }
  // A one-off window is a pair of instants; show them in the viewer's own zone.
  const zone = browserTimezone();
  return `${formatRunTime(w.starts_at, zone)} until ${formatRunTime(w.ends_at, zone)}`;
}

async function load() {
  const mine = ++loadSeq;
  loading.value = true;
  const res = await api(props.isAdmin ? '/api/maintenance-windows' : '/api/maintenance-windows/active');
  if (mine !== loadSeq) return;
  loading.value = false;
  if (res.ok) {
    windows.value = res.data ?? [];
    error.value = '';
    loaded.value = true;
  } else {
    error.value = res.error;
  }
}

async function onSaved() {
  editor.value = null;
  await load();
}

async function doDelete() {
  const w = confirmDelete.value;
  confirmBusy.value = true;
  busy.value = w.id;
  const res = await api(`/api/maintenance-windows/${w.id}`, { method: 'DELETE' });
  busy.value = 0;
  confirmBusy.value = false;
  confirmDelete.value = null;
  if (res.ok) showToast('Window deleted', w.name, 'success');
  else showToast('Could not delete it', res.error, 'error');
  await load();
}

// The current user may arrive after the page opened; the list depends on the role.
watch(() => props.isAdmin, load);

onMounted(() => {
  load();
  timer = setInterval(() => {
    if (!document.hidden && !editor.value && !confirmDelete.value) load();
  }, 30000);
});
onBeforeUnmount(() => {
  clearInterval(timer);
  loadSeq += 1;
});
</script>
