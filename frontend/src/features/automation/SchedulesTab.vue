<template>
  <div class="au-stack">
    <div class="au-row between">
      <p class="au-dim au-grow">
        A schedule runs one operation on a timetable, as you, with your permissions at the moment it runs. Runs never overlap and are skipped, or run once, if LightHouse was down.
      </p>
      <div class="au-row">
        <button type="button" class="au-btn" :disabled="loading" @click="load">Refresh</button>
        <button type="button" class="au-btn au-btn-primary" @click="editor = { schedule: null }">New schedule</button>
      </div>
    </div>

    <p v-if="loading && !loaded" class="au-dim" role="status">Loading schedules…</p>
    <div v-else-if="error && !loaded" class="au-callout bad" role="alert">
      <p>Could not load the schedules: {{ error }}</p>
      <button type="button" class="au-btn au-btn-sm" style="margin-top: 0.5rem" @click="load">Try again</button>
    </div>
    <div v-else-if="!schedules.length" class="au-card au-empty">
      <h3>No schedules yet</h3>
      <p>Schedule a nightly restart, a weekly stack redeploy or any other operation. You see the next runs, and the plain-English meaning of the timetable, before you save.</p>
      <button type="button" class="au-btn au-btn-primary" @click="editor = { schedule: null }">Create a schedule</button>
    </div>

    <div v-else class="au-stack">
      <div v-if="error" class="au-callout warn" role="alert">
        <p>Could not refresh the schedules ({{ error }}). What you see may be out of date.</p>
      </div>
      <div class="au-stack" role="list" aria-label="Schedules">
      <article v-for="s in schedules" :key="s.id" class="au-card au-stack" role="listitem">
        <div class="au-row between">
          <div class="au-row">
            <h3>{{ s.name }}</h3>
            <span v-if="!s.enabled" class="au-chip badge badge-dim">Disabled</span>
            <span v-else-if="s.running" class="au-chip badge badge-warning">Running</span>
            <span v-if="s.last_status" class="au-chip badge" :class="toneClass(runStatusInfo(s.last_status).tone)">{{ runStatusInfo(s.last_status).label }}</span>
          </div>
          <button
            type="button"
            class="au-switch"
            role="switch"
            :aria-checked="s.enabled ? 'true' : 'false'"
            :aria-label="`${s.name}: ${s.enabled ? 'enabled' : 'disabled'}`"
            :disabled="busy === s.id"
            @click="toggleEnabled(s)"
          >
            <span class="rail"><span class="knob"></span></span>
            <span>{{ s.enabled ? 'Enabled' : 'Disabled' }}</span>
          </button>
        </div>

        <p class="au-sentence"><strong>{{ s.description || s.cron_expr }}</strong> <span class="au-muted">({{ s.timezone }}, <code>{{ s.cron_expr }}</code>)</span></p>
        <p class="au-dim" style="margin: 0">
          {{ s.op_title || s.op_id }}<span v-if="paramText(s)"> · {{ paramText(s) }}</span>
        </p>
        <p class="au-muted">
          <template v-if="s.enabled && s.next_run_at">Next run {{ formatRunTime(s.next_run_at, s.timezone) }} ({{ timeUntil(s.next_run_at) }})</template>
          <template v-else-if="s.enabled">Calculating the next run…</template>
          <template v-else>Not scheduled while disabled</template>
          <template v-if="s.last_run_at"> · last run {{ timeAgo(s.last_run_at) }}</template>
          <template v-if="isAdmin"> · owner {{ s.owner_name || `#${s.owner_user_id}` }}</template>
          · {{ s.missed_run_policy === 'run_once' ? 'runs once after a downtime' : 'skips runs missed during a downtime' }}
        </p>
        <p v-if="s.last_message" class="au-muted">Last result: {{ s.last_message }}</p>

        <div v-if="results[s.id]" class="au-callout" :class="results[s.id].tone" aria-live="polite">
          <p>
            <strong>{{ results[s.id].heading }}</strong> {{ results[s.id].message }}
          </p>
          <ul v-if="results[s.id].findings.length">
            <li v-for="(f, i) in results[s.id].findings" :key="i">{{ f.message }}</li>
          </ul>
        </div>

        <div class="au-row">
          <button type="button" class="au-btn au-btn-sm" @click="editor = { schedule: s }">Edit</button>
          <button type="button" class="au-btn au-btn-sm" :disabled="busy === s.id || s.running" @click="runNow(s, true)">Dry run</button>
          <button type="button" class="au-btn au-btn-sm" :disabled="busy === s.id || s.running" @click="confirmRun = s">Run now</button>
          <button type="button" class="au-btn au-btn-sm au-btn-danger" :disabled="busy === s.id" @click="confirmDelete = s">Delete</button>
        </div>
      </article>
      </div>
    </div>

    <ScheduleEditor v-if="editor" :schedule="editor.schedule" :operations="operations" @close="editor = null" @saved="onSaved" />

    <ConfirmDialog v-if="confirmRun" :title="`Run “${confirmRun.name}” now?`" confirm-label="Run now" :busy="confirmBusy" @cancel="confirmRun = null" @confirm="doRun">
      <p class="au-dim">
        This runs {{ confirmRun.op_title || confirmRun.op_id }} right away, as {{ confirmRun.owner_name || 'its owner' }}, with the same checks as a scheduled run. The timetable does not change.
        Use <strong>Dry run</strong> to see what would happen first.
      </p>
    </ConfirmDialog>
    <ConfirmDialog v-if="confirmDelete" title="Delete this schedule?" confirm-label="Delete" danger :busy="confirmBusy" @cancel="confirmDelete = null" @confirm="doDelete">
      <p class="au-dim">Delete “{{ confirmDelete.name }}”? It will not run again.</p>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { onBeforeUnmount, onMounted, reactive, ref } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { showToast } from '../../utils/sharedState';
import ConfirmDialog from './ConfirmDialog.vue';
import ScheduleEditor from './ScheduleEditor.vue';
import { formatRunTime, timeUntil } from './cron.js';
import { buildSchedulePayload, runStatusInfo, scheduleFormFrom, toneClass } from './forms.js';

defineProps({
  operations: { type: Array, default: () => [] },
  isAdmin: { type: Boolean, default: false },
});

const schedules = ref([]);
const loading = ref(true);
const loaded = ref(false);
const error = ref('');
const editor = ref(null);
const confirmRun = ref(null);
const confirmDelete = ref(null);
const confirmBusy = ref(false);
const busy = ref(0);
const results = reactive({});
let timer = null;
let loadSeq = 0;

const paramText = (s) =>
  Object.entries(s.params ?? {})
    .map(([k, v]) => `${k}: ${v}`)
    .join(', ');

async function load() {
  const mine = ++loadSeq;
  loading.value = true;
  const res = await api('/api/schedules');
  if (mine !== loadSeq) return;
  loading.value = false;
  if (res.ok) {
    schedules.value = res.data ?? [];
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

async function toggleEnabled(s) {
  busy.value = s.id;
  const res = await api(`/api/schedules/${s.id}`, { method: 'PUT', body: buildSchedulePayload({ ...scheduleFormFrom(s), enabled: !s.enabled }) });
  busy.value = 0;
  if (!res.ok) showToast('Could not do that', res.error, 'error');
  await load();
}

// runNow shows the whole outcome, refusals included: a blocked or denied run
// answers with a report, not just an error message.
async function runNow(s, dryRun) {
  busy.value = s.id;
  const res = await api(`/api/schedules/${s.id}/run-now`, { method: 'POST', body: { dry_run: dryRun } });
  busy.value = 0;
  const report = res.data?.run ? res.data : null;
  if (report) {
    const status = report.run.status;
    const message = report.plan || report.run.message || '';
    results[s.id] = {
      heading: `${dryRun ? 'Dry run' : 'Run'}: ${runStatusInfo(status).label}.`,
      message,
      // The first blocking finding is what the message already says.
      findings: (report.findings ?? []).filter((f) => f.message !== message),
      tone: status === 'succeeded' || status === 'dry_run' ? 'good' : 'bad',
    };
  } else {
    results[s.id] = { heading: 'Could not run it.', message: res.error, findings: [], tone: 'bad' };
  }
  await load();
}

async function doRun() {
  const s = confirmRun.value;
  confirmBusy.value = true;
  await runNow(s, false);
  confirmBusy.value = false;
  confirmRun.value = null;
}

async function doDelete() {
  const s = confirmDelete.value;
  confirmBusy.value = true;
  const res = await api(`/api/schedules/${s.id}`, { method: 'DELETE' });
  confirmBusy.value = false;
  confirmDelete.value = null;
  if (res.ok) showToast('Schedule deleted', s.name, 'success');
  else showToast('Could not delete it', res.error, 'error');
  await load();
}

onMounted(() => {
  load();
  timer = setInterval(() => {
    if (!document.hidden && !editor.value && !confirmRun.value && !confirmDelete.value) load();
  }, 30000);
});
onBeforeUnmount(() => {
  clearInterval(timer);
  loadSeq += 1;
});
</script>
