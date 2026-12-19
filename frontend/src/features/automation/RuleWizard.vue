<template>
  <AutoModal :title="rule ? `Edit rule: ${rule.name}` : 'New automation rule'" @close="requestClose">
    <p v-if="loading" class="au-dim" role="status">Loading…</p>
    <div v-else-if="triggersError" class="au-callout bad" role="alert">
      <p>Could not load the trigger types: {{ triggersError }}</p>
      <button type="button" class="au-btn au-btn-sm" style="margin-top: 0.5rem" @click="load">Try again</button>
    </div>

    <template v-else>
      <ol class="au-steps" aria-label="Steps">
        <li v-for="(s, i) in steps" :key="s" class="au-step" :class="{ current: i === step, done: i < step }" :aria-current="i === step ? 'step' : undefined">
          {{ i + 1 }}. {{ s }}
        </li>
      </ol>

      <div v-if="serverError" class="au-callout bad" role="alert"><p>{{ serverError }}</p></div>

      <!-- 1. Trigger -->
      <section v-show="step === 0" class="au-stack" aria-label="Trigger">
        <fieldset class="au-fieldset">
          <legend>What should trigger the rule?</legend>
          <label v-for="t in triggers" :key="t.type" class="au-choice" :class="{ selected: form.trigger_type === t.type, disabled: !t.available }">
            <input type="radio" name="wizard-trigger" :checked="form.trigger_type === t.type" :disabled="!t.available" @change="chooseTrigger(t.type)" />
            <div>
              <strong>{{ t.title }}</strong>
              <span>{{ t.description }}</span>
              <span v-if="!t.available"> Needs LightHouse in hub mode.</span>
            </div>
          </label>
          <p v-if="shown.trigger_type" class="au-error" role="alert">{{ shown.trigger_type }}</p>
        </fieldset>
        <div v-if="info && info.fields.length" class="au-grid-2">
          <div v-for="f in info.fields" :key="f" class="au-field">
            <label :for="`wizard-${f}`">{{ TRIGGER_FIELDS[f].label }}</label>
            <input :id="`wizard-${f}`" v-model.number="form.trigger_params[f]" type="number" class="au-input" :min="TRIGGER_FIELDS[f].range[0]" :max="TRIGGER_FIELDS[f].range[1]" :aria-invalid="!!shown[f]" />
            <p class="au-help">From {{ TRIGGER_FIELDS[f].range[0] }} to {{ TRIGGER_FIELDS[f].range[1] }}.</p>
            <p v-if="shown[f]" class="au-error" role="alert">{{ shown[f] }}</p>
          </div>
        </div>
      </section>

      <!-- 2. Scope -->
      <section v-show="step === 1" class="au-stack" aria-label="Scope">
        <template v-if="target === 'container'">
          <div class="au-field">
            <label for="wizard-regex">Container names (regular expression)</label>
            <input id="wizard-regex" v-model="form.scope.container_regex" class="au-input au-mono" placeholder="^web-.*" :aria-invalid="!!shown.container_regex" aria-describedby="wizard-regex-help" />
            <p id="wizard-regex-help" class="au-help">Only containers whose name matches are looked at. Leave empty for every container you may manage.</p>
            <p v-if="shown.container_regex" class="au-error" role="alert">{{ shown.container_regex }}</p>
          </div>
          <div class="au-field">
            <label for="wizard-env">Environment label</label>
            <input id="wizard-env" v-model="form.scope.env" class="au-input" placeholder="staging" :aria-invalid="!!shown.env" aria-describedby="wizard-env-help" />
            <p id="wizard-env-help" class="au-help">Matches the container label <code>lighthouse.env</code>. Leave empty for any environment.</p>
            <p v-if="shown.env" class="au-error" role="alert">{{ shown.env }}</p>
          </div>
          <label class="au-check">
            <input v-model="form.prod_opt_in" type="checkbox" />
            <span>
              <strong>Also act on production containers</strong>
              <span class="au-help"> Containers labelled <code>lighthouse.env=prod</code> or <code>production</code> are skipped unless you opt in.</span>
            </span>
          </label>
        </template>
        <div v-else-if="target === 'system'" class="au-callout info">
          <p>Disk rules look at the host LightHouse runs on, so there is nothing to narrow down.</p>
        </div>
        <div v-if="target === 'node' || isHub || form.scope.node_id" class="au-field">
          <label for="wizard-node">Node</label>
          <input id="wizard-node" v-model="form.scope.node_id" class="au-input" :placeholder="target === 'node' ? 'All nodes' : 'Any node (or “local” for this host)'" :aria-invalid="!!shown.node_id" />
          <p v-if="shown.node_id" class="au-error" role="alert">{{ shown.node_id }}</p>
        </div>
        <div class="au-callout info">
          <p>A rule never touches the LightHouse container, excluded containers, or containers its owner may not see.</p>
        </div>
      </section>

      <!-- 3. Action -->
      <section v-show="step === 2" class="au-stack" aria-label="Action">
        <fieldset class="au-fieldset">
          <legend>What should happen?</legend>
          <label class="au-choice" :class="{ selected: form.action_kind === 'operation' }">
            <input type="radio" name="wizard-action" :checked="form.action_kind === 'operation'" @change="form.action_kind = 'operation'" />
            <div><strong>Run an operation</strong><span>Goes through the audited operation pipeline with the permissions you have.</span></div>
          </label>
          <label class="au-choice" :class="{ selected: form.action_kind === 'notify' }">
            <input type="radio" name="wizard-action" :checked="form.action_kind === 'notify'" @change="form.action_kind = 'notify'" />
            <div><strong>Only notify a person</strong><span>Adds an item to the attention list and sends an alert. Nothing is changed.</span></div>
          </label>
        </fieldset>

        <template v-if="form.action_kind === 'operation'">
          <div class="au-field">
            <label for="wizard-op">Operation</label>
            <select id="wizard-op" class="au-input" :value="form.op_id" :aria-invalid="!!shown.op_id" @change="chooseOperation($event.target.value)">
              <option value="">Choose an operation…</option>
              <optgroup v-for="group in operationGroups" :key="group.category" :label="group.category">
                <option v-for="o in group.items" :key="o.id" :value="o.id" :disabled="!o.can_run">{{ o.title }}{{ o.can_run ? '' : ' (not permitted)' }}</option>
              </optgroup>
            </select>
            <p v-if="shown.op_id" class="au-error" role="alert">{{ shown.op_id }}</p>
          </div>
          <div v-if="operation" class="au-callout" :class="operation.risk === 'high' ? 'bad' : operation.risk === 'medium' ? 'warn' : 'info'">
            <p><strong>{{ operation.title }}</strong> <span class="au-chip badge" :class="toneClass(operation.risk === 'high' ? 'error' : operation.risk === 'medium' ? 'warning' : 'success')">{{ operation.risk }} risk</span></p>
            <p>{{ operation.description }}</p>
          </div>
          <ParamFields v-if="operation" v-model="form.params" :operation="operation" :errors="shown" mode="rule" :container-trigger="target === 'container'" id-prefix="wizard-param" />
          <p v-if="shown.params" class="au-error" role="alert">{{ shown.params }}</p>
        </template>

        <label v-if="form.action_kind === 'operation'" class="au-check">
          <input v-model="form.notify_human" type="checkbox" />
          <span><strong>Also notify a person</strong><span class="au-help"> after it acts: an attention item and an alert.</span></span>
        </label>
        <div v-if="form.action_kind === 'notify' || form.notify_human" class="au-field">
          <label for="wizard-message">Message for the person (optional)</label>
          <textarea id="wizard-message" v-model="form.notify_message" class="au-input" maxlength="300" :aria-invalid="!!shown.notify_message"></textarea>
          <p v-if="shown.notify_message" class="au-error" role="alert">{{ shown.notify_message }}</p>
        </div>
      </section>

      <!-- 4. Guards and review -->
      <section v-show="step === 3" class="au-stack" aria-label="Guards and review">
        <div class="au-field">
          <label for="wizard-name">Name</label>
          <input id="wizard-name" v-model="form.name" class="au-input" maxlength="100" :aria-invalid="!!shown.name" />
          <p v-if="shown.name" class="au-error" role="alert">{{ shown.name }}</p>
        </div>
        <div class="au-grid-2">
          <div class="au-field">
            <label for="wizard-cooldown">Cooldown (seconds)</label>
            <input id="wizard-cooldown" v-model.number="form.cooldown_seconds" type="number" class="au-input" min="30" max="86400" :aria-invalid="!!shown.cooldown_seconds" />
            <p class="au-help">Wait at least this long before acting on the same thing again. Now: {{ cooldownText }}.</p>
            <p v-if="shown.cooldown_seconds" class="au-error" role="alert">{{ shown.cooldown_seconds }}</p>
          </div>
          <div class="au-field">
            <label for="wizard-attempts">Attempts per hour</label>
            <input id="wizard-attempts" v-model.number="form.max_attempts_per_hour" type="number" class="au-input" min="1" max="60" :aria-invalid="!!shown.max_attempts_per_hour" />
            <p class="au-help">Acting more often than this means it is not helping: the breaker opens.</p>
            <p v-if="shown.max_attempts_per_hour" class="au-error" role="alert">{{ shown.max_attempts_per_hour }}</p>
          </div>
          <div class="au-field">
            <label for="wizard-breaker">Circuit breaker after</label>
            <input id="wizard-breaker" v-model.number="form.breaker_threshold" type="number" class="au-input" min="1" max="20" :aria-invalid="!!shown.breaker_threshold" />
            <p class="au-help">failed or ineffective attempts in a row. The rule then stops and asks a person to reset it.</p>
            <p v-if="shown.breaker_threshold" class="au-error" role="alert">{{ shown.breaker_threshold }}</p>
          </div>
        </div>
        <label class="au-check">
          <input v-model="form.enabled" type="checkbox" />
          <span><strong>Enabled</strong><span class="au-help"> A switched-off rule is kept but never evaluated.</span></span>
        </label>

        <div class="au-callout info">
          <p><strong>{{ sentence }}</strong></p>
          <p v-if="!rule">New rules start in <strong>dry-run</strong>: they write what they would do to the log and change nothing until you switch them on.</p>
          <p v-else-if="!rule.dry_run">Changing what a live rule does puts it back into dry-run.</p>
        </div>

        <BacktestPanel :payload="payload" :ready="backtestReady" />
      </section>
    </template>

    <template #footer>
      <button type="button" class="au-btn" :disabled="saving" @click="requestClose">Cancel</button>
      <button v-if="step > 0" type="button" class="au-btn" :disabled="saving" @click="back">Back</button>
      <button v-if="step < steps.length - 1" type="button" class="au-btn au-btn-primary" :disabled="loading || !!triggersError" @click="next">Next</button>
      <button v-else type="button" class="au-btn au-btn-primary" :disabled="saving || loading || !!triggersError" @click="save">
        {{ saving ? 'Saving…' : rule ? 'Save changes' : 'Create rule' }}
      </button>
    </template>
  </AutoModal>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue';
import { api } from '../_shared/api.js';
import { showToast, sharedState } from '../../utils/sharedState';
import AutoModal from './AutoModal.vue';
import ParamFields from './ParamFields.vue';
import BacktestPanel from './BacktestPanel.vue';
import { blankRuleForm, ruleFormFrom, validateRuleForm, buildRulePayload, ruleSentence, triggerInfoOf, toneClass, TRIGGER_FIELDS } from './forms.js';

const props = defineProps({
  rule: { type: Object, default: null },
  template: { type: Object, default: null },
  operations: { type: Array, default: () => [] },
});
const emit = defineEmits(['close', 'saved']);

const steps = ['Trigger', 'Scope', 'Action', 'Guards & review'];
const triggers = ref([]);
const triggersError = ref('');
const loading = ref(true);
const step = ref(0);
const touched = ref(-1);
const saving = ref(false);
const serverError = ref('');
const form = reactive(blankRuleForm());

const isHub = computed(() => sharedState.deploymentMode === 'hub');
const info = computed(() => triggerInfoOf(form.trigger_type, triggers.value));
const target = computed(() => info.value?.target ?? 'container');
const operation = computed(() => props.operations.find((o) => o.id === form.op_id) ?? null);
const payload = computed(() => buildRulePayload(form, triggers.value));
const validation = computed(() => validateRuleForm(form, { triggers: triggers.value, operations: props.operations }));
const sentence = computed(() => ruleSentence({ ...payload.value, op_title: operation.value?.title }, { operations: props.operations }));

const operationGroups = computed(() => {
  const groups = new Map();
  for (const o of props.operations) {
    if (!groups.has(o.category)) groups.set(o.category, []);
    groups.get(o.category).push(o);
  }
  return [...groups].map(([category, items]) => ({ category, items }));
});

const cooldownText = computed(() => {
  const s = Number(form.cooldown_seconds);
  if (!Number.isFinite(s) || s <= 0) return '—';
  if (s < 120) return `${s} seconds`;
  if (s < 7200) return `${Math.round(s / 60)} minutes`;
  return `${(s / 3600).toFixed(1).replace(/\.0$/, '')} hours`;
});

// Which step a field lives on, so a mistake sends the person back to it.
const TRIGGER_KEYS = new Set(['trigger_type', ...Object.keys(TRIGGER_FIELDS)]);
function stepOfKey(key) {
  if (TRIGGER_KEYS.has(key)) return 0;
  if (['container_regex', 'env', 'node_id'].includes(key)) return 1;
  if (['op_id', 'params', 'notify_message'].includes(key) || key.startsWith('param:')) return 2;
  return 3;
}

// Mistakes are only shown for steps the person has tried to leave, on the
// step they belong to, and disappear as they are fixed.
const shown = computed(() =>
  Object.fromEntries(Object.entries(validation.value.errors).filter(([key]) => stepOfKey(key) <= touched.value && stepOfKey(key) === step.value)),
);

const backtestReady = computed(() => Object.keys(validation.value.errors).every((key) => stepOfKey(key) >= 2 && !['cooldown_seconds', 'max_attempts_per_hour', 'breaker_threshold'].includes(key)));

function chooseTrigger(type) {
  const next = triggerInfoOf(type, triggers.value);
  form.trigger_type = type;
  form.trigger_params = { ...(next?.defaults ?? {}) };
  if (next?.target !== 'container') {
    form.scope.container_regex = '';
    form.scope.env = '';
    for (const [name, value] of Object.entries(form.params)) {
      if (String(value).includes('{{container}}')) form.params[name] = '';
    }
  }
}

function chooseOperation(id) {
  form.op_id = id;
  const chosen = props.operations.find((o) => o.id === id);
  const params = {};
  for (const p of chosen?.params ?? []) {
    if (p.type === 'container' && target.value === 'container') params[p.name] = '{{container}}';
  }
  form.params = params;
}

function next() {
  touched.value = Math.max(touched.value, step.value);
  const blocked = Object.keys(validation.value.errors).some((key) => stepOfKey(key) === step.value);
  if (!blocked) step.value += 1;
}

function back() {
  if (step.value > 0) step.value -= 1;
}

// A request in flight cannot be called back, so the dialog stays until it ends.
function requestClose() {
  if (!saving.value) emit('close');
}

async function save() {
  if (saving.value) return;
  touched.value = steps.length - 1;
  serverError.value = '';
  if (!validation.value.ok) {
    step.value = Math.min(...Object.keys(validation.value.errors).map(stepOfKey));
    return;
  }
  saving.value = true;
  const res = props.rule
    ? await api(`/api/automation/rules/${props.rule.id}`, { method: 'PUT', body: payload.value })
    : await api('/api/automation/rules', { method: 'POST', body: payload.value });
  saving.value = false;
  if (!res.ok) {
    serverError.value = res.error;
    return;
  }
  showToast(props.rule ? 'Rule saved' : 'Rule created', res.data?.notice || (props.rule ? payload.value.name : `${payload.value.name} starts in dry-run mode.`), 'success');
  emit('saved', res.data);
}

async function load() {
  loading.value = true;
  triggersError.value = '';
  const res = await api('/api/automation/triggers');
  if (!res.ok) {
    triggersError.value = res.error;
    loading.value = false;
    return;
  }
  triggers.value = res.data ?? [];
  const source = props.rule ?? props.template?.rule ?? null;
  Object.assign(form, source ? ruleFormFrom(source, triggers.value) : blankRuleForm('unhealthy_for', triggers.value));
  if (props.template && !props.rule) form.enabled = true;
  loading.value = false;
}

onMounted(load);
</script>
