<template>
  <AutoModal :title="existing ? `Edit window: ${existing.name}` : 'New maintenance window'" @close="requestClose">
    <div v-if="serverError" class="au-callout bad" role="alert"><p>{{ serverError }}</p></div>

    <div class="au-field">
      <label for="win-name">Name</label>
      <input id="win-name" v-model="form.name" class="au-input" maxlength="100" :aria-invalid="!!shown.name" />
      <p v-if="shown.name" class="au-error" role="alert">{{ shown.name }}</p>
    </div>

    <fieldset class="au-fieldset">
      <legend>What does it cover?</legend>
      <label class="au-choice" :class="{ selected: form.scope_kind === 'all' }">
        <input v-model="form.scope_kind" type="radio" name="win-scope" value="all" />
        <div><strong>Everything</strong><span>All containers, and host-level alerts.</span></div>
      </label>
      <label class="au-choice" :class="{ selected: form.scope_kind === 'container_pattern' }">
        <input v-model="form.scope_kind" type="radio" name="win-scope" value="container_pattern" />
        <div><strong>Containers matching a pattern</strong><span>A regular expression matched against container names.</span></div>
      </label>
      <label class="au-choice" :class="{ selected: form.scope_kind === 'label_env' }">
        <input v-model="form.scope_kind" type="radio" name="win-scope" value="label_env" />
        <div><strong>An environment</strong><span>Containers labelled <code>lighthouse.env</code> with this value.</span></div>
      </label>
      <div v-if="form.scope_kind !== 'all'" class="au-field">
        <label for="win-pattern">{{ form.scope_kind === 'label_env' ? 'Environment' : 'Container pattern' }}</label>
        <input id="win-pattern" v-model="form.pattern" class="au-input au-mono" :placeholder="form.scope_kind === 'label_env' ? 'staging' : '^db-.*'" :aria-invalid="!!shown.pattern" />
        <p v-if="shown.pattern" class="au-error" role="alert">{{ shown.pattern }}</p>
      </div>
      <p v-if="shown.scope_kind" class="au-error" role="alert">{{ shown.scope_kind }}</p>
    </fieldset>

    <fieldset class="au-fieldset">
      <legend>When</legend>
      <div class="au-row">
        <button type="button" class="au-pill" :class="{ active: !form.recurring }" :aria-pressed="!form.recurring" @click="form.recurring = false">Once</button>
        <button type="button" class="au-pill" :class="{ active: form.recurring }" :aria-pressed="form.recurring" @click="form.recurring = true">Repeats</button>
      </div>

      <div v-if="!form.recurring" class="au-grid-2">
        <div class="au-field">
          <label for="win-start">Starts</label>
          <input id="win-start" v-model="form.starts_at" type="datetime-local" class="au-input" :aria-invalid="!!shown.starts_at" />
          <p v-if="shown.starts_at" class="au-error" role="alert">{{ shown.starts_at }}</p>
        </div>
        <div class="au-field">
          <label for="win-end">Ends</label>
          <input id="win-end" v-model="form.ends_at" type="datetime-local" class="au-input" :aria-invalid="!!shown.ends_at" />
          <p v-if="shown.ends_at" class="au-error" role="alert">{{ shown.ends_at }}</p>
        </div>
        <p class="au-help">Your browser’s time zone. At most 31 days.</p>
      </div>

      <template v-else>
        <div class="au-grid-2">
          <div class="au-field">
            <label for="win-preset">Starts</label>
            <select id="win-preset" class="au-input" :value="preset" @change="choosePreset($event.target.value)">
              <option v-for="p in CRON_PRESETS" :key="p.id" :value="p.id">{{ p.label }}</option>
              <option value="custom">Custom expression</option>
            </select>
          </div>
          <div class="au-field">
            <label for="win-tz">Time zone</label>
            <input id="win-tz" v-model="form.timezone" class="au-input" list="win-tz-list" autocomplete="off" :aria-invalid="!!shown.timezone" />
            <datalist id="win-tz-list"><option v-for="z in zones" :key="z" :value="z"></option></datalist>
            <p v-if="shown.timezone" class="au-error" role="alert">{{ shown.timezone }}</p>
          </div>
        </div>
        <div class="au-field">
          <label for="win-cron">Cron expression for each start</label>
          <input id="win-cron" v-model="form.cron_expr" class="au-input au-mono" autocomplete="off" spellcheck="false" :aria-invalid="!!shown.cron_expr" />
          <p v-if="shown.cron_expr" class="au-error" role="alert">{{ shown.cron_expr }}</p>
        </div>
        <div class="au-field">
          <label for="win-duration">Lasts (minutes)</label>
          <input id="win-duration" v-model.number="form.duration_minutes" type="number" class="au-input" min="1" max="10080" :aria-invalid="!!shown.duration_minutes" />
          <div class="au-row" role="group" aria-label="Common durations">
            <button v-for="d in DURATIONS" :key="d.minutes" type="button" class="au-pill" :class="{ active: form.duration_minutes === d.minutes }" @click="form.duration_minutes = d.minutes">{{ d.label }}</button>
          </div>
          <p v-if="shown.duration_minutes" class="au-error" role="alert">{{ shown.duration_minutes }}</p>
        </div>
        <div class="au-callout info" aria-live="polite">
          <p v-if="!cronCheck.ok">{{ cronCheck.error }}</p>
          <template v-else>
            <p><strong>{{ description }}</strong> <span class="au-muted">({{ form.timezone }})</span></p>
            <p v-if="preview.error" class="au-error">{{ preview.error }}</p>
            <ul v-else-if="preview.next.length">
              <li v-for="t in preview.next" :key="t">{{ formatRunTime(t, form.timezone) }}</li>
            </ul>
          </template>
        </div>
      </template>
    </fieldset>

    <fieldset class="au-fieldset">
      <legend>While it is in force</legend>
      <label class="au-check"><input v-model="form.suppress_alerts" type="checkbox" /><span><strong>Mute alerts</strong><span class="au-help"> They are recorded in the alert history as suppressed.</span></span></label>
      <label class="au-check"><input v-model="form.hold_automation" type="checkbox" /><span><strong>Hold automation</strong><span class="au-help"> Rules and schedules do not act; people only get a warning.</span></span></label>
      <label class="au-check"><input v-model="form.hold_updates" type="checkbox" /><span><strong>Hold updates</strong><span class="au-help"> For the update pipeline.</span></span></label>
      <p v-if="shown.effects" class="au-error" role="alert">{{ shown.effects }}</p>
    </fieldset>

    <div class="au-field">
      <label for="win-banner">Banner text (optional)</label>
      <input id="win-banner" v-model="form.banner" class="au-input" maxlength="300" placeholder="Planned database upgrade, back by 04:00" :aria-invalid="!!shown.banner" />
      <p class="au-help">Shown to everyone on the dashboard while the window is in force.</p>
      <p v-if="shown.banner" class="au-error" role="alert">{{ shown.banner }}</p>
    </div>

    <template #footer>
      <button type="button" class="au-btn" :disabled="saving" @click="requestClose">Cancel</button>
      <button type="button" class="au-btn au-btn-primary" :disabled="saving" @click="save">{{ saving ? 'Saving…' : existing ? 'Save changes' : 'Create window' }}</button>
    </template>
  </AutoModal>
</template>

<script setup>
import { computed, reactive, ref } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import AutoModal from './AutoModal.vue';
import { CRON_PRESETS, browserTimezone, formatRunTime, presetFor, timezoneOptions } from './cron.js';
import { blankWindowForm, buildWindowPayload, validateWindowForm, windowFormFrom } from './forms.js';
import { useCronPreview } from './useCronPreview.js';

const props = defineProps({ existing: { type: Object, default: null } });
const emit = defineEmits(['close', 'saved']);

const DURATIONS = [
  { label: '30 min', minutes: 30 },
  { label: '1 h', minutes: 60 },
  { label: '2 h', minutes: 120 },
  { label: '4 h', minutes: 240 },
  { label: '8 h', minutes: 480 },
  { label: '24 h', minutes: 1440 },
];

const zone = browserTimezone();
const form = reactive(props.existing ? windowFormFrom(props.existing, zone) : blankWindowForm(zone));
const zones = timezoneOptions();
const attempted = ref(false);
const saving = ref(false);
const serverError = ref('');
const { preview, cronCheck, description } = useCronPreview(
  () => (form.recurring ? form.cron_expr : ''),
  () => form.timezone,
);

const preset = computed(() => presetFor(form.cron_expr));
const validation = computed(() => validateWindowForm(form));
const shown = computed(() => (attempted.value ? validation.value.errors : {}));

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
  const body = buildWindowPayload(form);
  const res = props.existing
    ? await api(`/api/maintenance-windows/${props.existing.id}`, { method: 'PUT', body })
    : await api('/api/maintenance-windows', { method: 'POST', body });
  saving.value = false;
  if (!res.ok) {
    serverError.value = res.error;
    return;
  }
  showToast(props.existing ? 'Window saved' : 'Window created', body.name, 'success');
  emit('saved', res.data);
}
</script>
