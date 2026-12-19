<template>
  <AutoModal :title="schedule ? `Edit schedule: ${schedule.name}` : 'New schedule'" @close="requestClose">
    <div v-if="serverError" class="au-callout bad" role="alert"><p>{{ serverError }}</p></div>

    <div class="au-field">
      <label for="sched-name">Name</label>
      <input id="sched-name" v-model="form.name" class="au-input" maxlength="100" :aria-invalid="!!shown.name" />
      <p v-if="shown.name" class="au-error" role="alert">{{ shown.name }}</p>
    </div>

    <div class="au-field">
      <label for="sched-op">Operation</label>
      <select id="sched-op" class="au-input" :value="form.op_id" :aria-invalid="!!shown.op_id" @change="chooseOperation($event.target.value)">
        <option value="">Choose an operation…</option>
        <optgroup v-for="group in operationGroups" :key="group.category" :label="group.category">
          <option v-for="o in group.items" :key="o.id" :value="o.id" :disabled="!o.can_run">{{ o.title }}{{ o.can_run ? '' : ' (not permitted)' }}</option>
        </optgroup>
      </select>
      <p v-if="shown.op_id" class="au-error" role="alert">{{ shown.op_id }}</p>
      <p v-if="operation" class="au-help">{{ operation.description }}</p>
    </div>
    <ParamFields v-if="operation" v-model="form.params" :operation="operation" :errors="shown" mode="schedule" id-prefix="sched-param" />
    <p v-if="shown.params" class="au-error" role="alert">{{ shown.params }}</p>

    <fieldset class="au-fieldset">
      <legend>When</legend>
      <div class="au-grid-2">
        <div class="au-field">
          <label for="sched-preset">Preset</label>
          <select id="sched-preset" class="au-input" :value="preset" @change="choosePreset($event.target.value)">
            <option v-for="p in CRON_PRESETS" :key="p.id" :value="p.id">{{ p.label }}</option>
            <option value="custom">Custom expression</option>
          </select>
        </div>
        <div class="au-field">
          <label for="sched-tz">Time zone</label>
          <input id="sched-tz" v-model="form.timezone" class="au-input" list="sched-tz-list" autocomplete="off" :aria-invalid="!!shown.timezone" />
          <datalist id="sched-tz-list"><option v-for="z in zones" :key="z" :value="z"></option></datalist>
          <p v-if="shown.timezone" class="au-error" role="alert">{{ shown.timezone }}</p>
        </div>
      </div>
      <div class="au-field">
        <label for="sched-cron">Cron expression</label>
        <input id="sched-cron" v-model="form.cron_expr" class="au-input au-mono" autocomplete="off" spellcheck="false" :aria-invalid="!!shown.cron_expr" aria-describedby="sched-cron-help" />
        <p id="sched-cron-help" class="au-help">Minute, hour, day of month, month, day of week. Daylight-saving changes are handled in the chosen time zone.</p>
        <p v-if="shown.cron_expr" class="au-error" role="alert">{{ shown.cron_expr }}</p>
      </div>
      <div class="au-callout info" aria-live="polite">
        <p v-if="!cronCheck.ok">{{ cronCheck.error }}</p>
        <template v-else>
          <p><strong>{{ description }}</strong> <span class="au-muted">({{ form.timezone }})</span></p>
          <p v-if="preview.error" class="au-error">{{ preview.error }}</p>
          <template v-else-if="preview.next.length">
            <p class="au-muted">Next {{ preview.next.length }} runs:</p>
            <ul>
              <li v-for="t in preview.next" :key="t">{{ formatRunTime(t, form.timezone) }}</li>
            </ul>
          </template>
          <p v-else-if="preview.loading" class="au-muted">Calculating the next runs…</p>
        </template>
      </div>
    </fieldset>

    <fieldset class="au-fieldset">
      <legend>If a run was missed while LightHouse was not running</legend>
      <label class="au-choice" :class="{ selected: form.missed_run_policy === 'skip' }">
        <input v-model="form.missed_run_policy" type="radio" name="sched-missed" value="skip" />
        <div><strong>Skip it</strong><span>Wait for the next scheduled time.</span></div>
      </label>
      <label class="au-choice" :class="{ selected: form.missed_run_policy === 'run_once' }">
        <input v-model="form.missed_run_policy" type="radio" name="sched-missed" value="run_once" />
        <div><strong>Run it once when LightHouse is back</strong><span>Even if several runs were missed, it runs a single time.</span></div>
      </label>
    </fieldset>

    <label v-if="hasContainerParam" class="au-check">
      <input v-model="form.skip_if_unhealthy" type="checkbox" />
      <span><strong>Skip the run while the container is unhealthy</strong></span>
    </label>
    <label class="au-check">
      <input v-model="form.notify_on_failure" type="checkbox" />
      <span><strong>Send an alert when a run fails</strong><span class="au-help"> Uses the “Schedule Failed” alert rule, which an administrator has to switch on.</span></span>
    </label>
    <label class="au-check">
      <input v-model="form.enabled" type="checkbox" />
      <span><strong>Enabled</strong></span>
    </label>
    <p class="au-help">The schedule runs with your permissions as they are at run time. If you lose the right to run this operation, the runs are denied.</p>

    <template #footer>
      <button type="button" class="au-btn" :disabled="saving" @click="requestClose">Cancel</button>
      <button type="button" class="au-btn au-btn-primary" :disabled="saving" @click="save">{{ saving ? 'Saving…' : schedule ? 'Save changes' : 'Create schedule' }}</button>
    </template>
  </AutoModal>
</template>

<script setup>
import { computed, reactive, ref } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import AutoModal from './AutoModal.vue';
import ParamFields from './ParamFields.vue';
import { CRON_PRESETS, browserTimezone, formatRunTime, presetFor, timezoneOptions } from './cron.js';
import { blankScheduleForm, buildSchedulePayload, scheduleFormFrom, validateScheduleForm } from './forms.js';
import { useCronPreview } from './useCronPreview.js';

const props = defineProps({
  schedule: { type: Object, default: null },
  operations: { type: Array, default: () => [] },
});
const emit = defineEmits(['close', 'saved']);

const form = reactive(props.schedule ? scheduleFormFrom(props.schedule) : blankScheduleForm(browserTimezone()));
const zones = timezoneOptions();
const attempted = ref(false);
const saving = ref(false);
const serverError = ref('');
const { preview, cronCheck, description } = useCronPreview(
  () => form.cron_expr,
  () => form.timezone,
);

const operation = computed(() => props.operations.find((o) => o.id === form.op_id) ?? null);
const hasContainerParam = computed(() => !!operation.value?.params.some((p) => p.type === 'container'));
const preset = computed(() => presetFor(form.cron_expr));
const validation = computed(() => validateScheduleForm(form, { operations: props.operations }));
const shown = computed(() => (attempted.value ? validation.value.errors : {}));

const operationGroups = computed(() => {
  const groups = new Map();
  for (const o of props.operations) {
    if (!groups.has(o.category)) groups.set(o.category, []);
    groups.get(o.category).push(o);
  }
  return [...groups].map(([category, items]) => ({ category, items }));
});

function chooseOperation(id) {
  form.op_id = id;
  form.params = {};
}

function choosePreset(id) {
  const found = CRON_PRESETS.find((p) => p.id === id);
  if (found) form.cron_expr = found.expr;
}

// A request in flight cannot be called back, so the dialog stays until it ends.
function requestClose() {
  if (!saving.value) emit('close');
}

async function save() {
  if (saving.value) return;
  attempted.value = true;
  serverError.value = '';
  if (!validation.value.ok) return;
  saving.value = true;
  const body = buildSchedulePayload(form);
  // The option is only offered for operations that act on a container.
  if (!hasContainerParam.value) body.skip_if_unhealthy = false;
  const res = props.schedule
    ? await api(`/api/schedules/${props.schedule.id}`, { method: 'PUT', body })
    : await api('/api/schedules', { method: 'POST', body });
  saving.value = false;
  if (!res.ok) {
    serverError.value = res.error;
    return;
  }
  showToast(props.schedule ? 'Schedule saved' : 'Schedule created', body.name, 'success');
  emit('saved', res.data);
}
</script>
