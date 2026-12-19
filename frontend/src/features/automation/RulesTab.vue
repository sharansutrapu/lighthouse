<template>
  <div class="au-stack">
    <div class="au-row between">
      <p class="au-dim au-grow">
        A rule says “when this happens, do that safely”. Every rule starts in <strong>dry-run</strong>, acts with its owner’s permissions, and stops by itself when it is not helping.
      </p>
      <div class="au-row">
        <button type="button" class="au-btn" :disabled="loading" @click="load">Refresh</button>
        <button type="button" class="au-btn au-btn-primary" @click="openWizard(null, null)">New rule</button>
      </div>
    </div>

    <p v-if="loading && !loaded" class="au-dim" role="status">Loading rules…</p>
    <div v-else-if="error && !loaded" class="au-callout bad" role="alert">
      <p>Could not load the automation rules: {{ error }}</p>
      <button type="button" class="au-btn au-btn-sm" style="margin-top: 0.5rem" @click="load">Try again</button>
    </div>

    <template v-else>
      <div v-if="error" class="au-callout warn" role="alert">
        <p>Could not refresh the automation rules ({{ error }}). What you see may be out of date.</p>
      </div>
      <section v-if="templates.length" class="au-stack" aria-labelledby="au-templates-h">
        <div class="au-row between">
          <h3 id="au-templates-h" style="margin: 0; font-size: 1rem">Start from a template</h3>
          <button type="button" class="au-btn au-btn-sm" :aria-expanded="showTemplates" aria-controls="au-templates" @click="showTemplates = !showTemplates">
            {{ showTemplates ? 'Hide' : 'Show' }}
          </button>
        </div>
        <div v-show="showTemplates" id="au-templates" class="au-grid">
          <article v-for="t in templates" :key="t.id" class="au-card au-stack" :class="{ warn: !t.available }">
            <h3>{{ t.title }}</h3>
            <p class="au-dim" style="margin: 0">{{ t.summary }}</p>
            <ul class="au-dim" style="margin: 0; padding-left: 1.1rem">
              <li v-for="(d, i) in t.details" :key="i">{{ d }}</li>
            </ul>
            <p v-if="!t.available" class="au-help">{{ t.unavailable_reason }}</p>
            <button type="button" class="au-btn au-btn-sm" :disabled="!t.available" @click="openWizard(null, t)">Use this template</button>
          </article>
        </div>
      </section>

      <div v-if="!rules.length" class="au-card au-empty">
        <h3>No automation rules yet</h3>
        <p>
          Start from a template above, or create a rule of your own. A new rule only <em>logs</em> what it would do until you switch it on, so it is safe to try.
        </p>
        <button type="button" class="au-btn au-btn-primary" @click="openWizard(null, null)">Create your first rule</button>
      </div>

      <div v-else class="au-stack" role="list" aria-label="Automation rules">
        <article v-for="rule in rules" :key="rule.id" class="au-card au-stack" :class="{ bad: rule.status === 'breaker_open' }" role="listitem">
          <div class="au-row between">
            <div class="au-row">
              <h3>{{ rule.name }}</h3>
              <span class="au-chip badge" :class="toneClass(statusChip(rule).tone)">{{ statusChip(rule).label }}</span>
              <span v-if="!rule.owner_can_run" class="au-chip badge badge-error" title="Every run of this rule is denied">Owner can’t run it</span>
              <span v-if="rule.prod_opt_in" class="au-chip badge badge-warning">Includes production</span>
            </div>
            <div class="au-row">
              <button
                type="button"
                class="au-switch"
                role="switch"
                :aria-checked="rule.dry_run ? 'false' : 'true'"
                :aria-label="`${rule.name}: ${rule.dry_run ? 'dry-run, switch on' : 'live, back to dry-run'}`"
                :disabled="busy === rule.id"
                @click="rule.dry_run ? askLive(rule) : backToDryRun(rule)"
              >
                <span class="rail"><span class="knob"></span></span>
                <span>{{ rule.dry_run ? 'Dry-run' : 'Live' }}</span>
              </button>
            </div>
          </div>

          <p class="au-sentence">{{ ruleSentence(rule, { operations }) }}</p>
          <p class="au-muted">
            <span v-if="isAdmin">Owner: {{ rule.owner_name || `#${rule.owner_user_id}` }} · </span>
            Cooldown {{ rule.cooldown_seconds }} s · at most {{ rule.max_attempts_per_hour }} per hour · breaker after {{ rule.breaker_threshold }} failures ·
            {{ rule.last_fired_at ? `last acted ${timeAgo(rule.last_fired_at)}` : 'has not acted yet' }}
          </p>
          <p v-if="recentText(rule)" class="au-muted">Last 24 hours: {{ recentText(rule) }}</p>

          <div v-if="rule.status === 'breaker_open'" class="au-callout bad" role="alert">
            <p>
              <strong>The circuit breaker is open.</strong> The rule stopped after repeated failed or ineffective attempts
              {{ rule.breaker_opened_at ? `(${timeAgo(rule.breaker_opened_at)})` : '' }} and asked a person to take over. Fix the cause, then reset it.
            </p>
            <button type="button" class="au-btn au-btn-sm au-btn-warn" style="margin-top: 0.5rem" :disabled="busy === rule.id" @click="confirm = { kind: 'reset', rule }">Reset the circuit breaker</button>
          </div>
          <div v-if="!rule.owner_can_run" class="au-callout warn">
            <p>The owner’s account is inactive or may no longer run this operation, so every run is denied until that changes.</p>
          </div>

          <div class="au-row">
            <button type="button" class="au-btn au-btn-sm" @click="openWizard(rule, null)">Edit</button>
            <button type="button" class="au-btn au-btn-sm" :aria-expanded="backtestFor === rule.id" @click="backtestFor = backtestFor === rule.id ? null : rule.id">Backtest</button>
            <button type="button" class="au-btn au-btn-sm" :disabled="busy === rule.id" @click="toggleEnabled(rule)">{{ rule.enabled ? 'Disable' : 'Enable' }}</button>
            <button type="button" class="au-btn au-btn-sm" @click="emit('show-log', rule.id)">Log</button>
            <button type="button" class="au-btn au-btn-sm au-btn-danger" :disabled="busy === rule.id" @click="confirm = { kind: 'delete', rule }">Delete</button>
          </div>

          <BacktestPanel v-if="backtestFor === rule.id" :rule-id="rule.id" />
        </article>
      </div>
    </template>

    <RuleWizard v-if="wizard" :rule="wizard.rule" :template="wizard.template" :operations="operations" @close="wizard = null" @saved="onSaved" />

    <ConfirmDialog v-if="confirm" :title="confirmTitle" :confirm-label="confirmLabel" :danger="confirm.kind === 'delete'" :busy="confirmBusy" @cancel="confirm = null" @confirm="runConfirmed">
      <p v-if="confirm.kind === 'live'" class="au-dim">
        “{{ confirm.rule.name }}” will start <strong>really acting</strong>: {{ ruleSentence(confirm.rule, { operations }) }}. It acts with {{ ownerLabel(confirm.rule) }} permissions, never more.
        Check its log and run a backtest first if you have not.
      </p>
      <p v-else-if="confirm.kind === 'delete'" class="au-dim">
        Delete “{{ confirm.rule.name }}” and its log? This cannot be undone.
      </p>
      <p v-else class="au-dim">
        Close the circuit breaker of “{{ confirm.rule.name }}”? It will act again the next time it is triggered, counting attempts afresh. Only do this once the underlying problem is fixed.
      </p>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { showToast } from '../../utils/sharedState';
import BacktestPanel from './BacktestPanel.vue';
import ConfirmDialog from './ConfirmDialog.vue';
import RuleWizard from './RuleWizard.vue';
import { buildRulePayload, decisionInfo, ruleFormFrom, ruleSentence, statusChip, toneClass } from './forms.js';

defineProps({
  operations: { type: Array, default: () => [] },
  isAdmin: { type: Boolean, default: false },
});
const emit = defineEmits(['show-log']);

const rules = ref([]);
const templates = ref([]);
const loading = ref(true);
const loaded = ref(false);
const error = ref('');
const showTemplates = ref(true);
const wizard = ref(null);
const confirm = ref(null);
const confirmBusy = ref(false);
const busy = ref(0);
const backtestFor = ref(null);
let timer = null;
let loadSeq = 0;
let firstLoad = true;

const confirmTitle = computed(() => {
  if (confirm.value?.kind === 'live') return `Switch on “${confirm.value.rule.name}”?`;
  if (confirm.value?.kind === 'delete') return 'Delete this rule?';
  return 'Reset the circuit breaker?';
});
const confirmLabel = computed(() => ({ live: 'Switch on', delete: 'Delete', reset: 'Reset' })[confirm.value?.kind] ?? 'Confirm');

const ownerLabel = (rule) => (rule.owner_name ? `${rule.owner_name}’s` : 'its owner’s');

function recentText(rule) {
  return Object.entries(rule.recent ?? {})
    .filter(([, n]) => n > 0)
    .map(([decision, n]) => `${n} ${decisionInfo(decision).label.toLowerCase()}`)
    .join(' · ');
}

async function load() {
  const mine = ++loadSeq;
  loading.value = true;
  const [list, tpl] = await Promise.all([api('/api/automation/rules'), api('/api/automation/templates')]);
  if (mine !== loadSeq) return;
  loading.value = false;
  if (list.ok) {
    rules.value = list.data ?? [];
    error.value = '';
    loaded.value = true;
  } else {
    error.value = list.error;
  }
  if (tpl.ok) templates.value = tpl.data ?? [];
  if (firstLoad && list.ok) {
    // Templates lead the page until there is a rule of one's own to look at.
    showTemplates.value = rules.value.length === 0;
    firstLoad = false;
  }
}

function openWizard(rule, template) {
  wizard.value = { rule, template };
}

async function onSaved() {
  wizard.value = null;
  await load();
}

// act runs one request for a rule and refreshes the list; a refusal is shown, not swallowed.
async function act(rule, request, success) {
  busy.value = rule.id;
  const res = await request();
  busy.value = 0;
  if (res.ok) {
    // The server says so when a change put a live rule back into dry-run.
    if (res.data?.notice) showToast('Rule changed', res.data.notice, 'warning');
    else if (success) showToast(success.title, success.message, 'success');
  } else {
    showToast('Could not do that', res.error, 'error');
  }
  await load();
  return res.ok;
}

const toggleEnabled = (rule) =>
  act(rule, () => api(`/api/automation/rules/${rule.id}`, { method: 'PUT', body: buildRulePayload({ ...ruleFormFrom(rule), enabled: !rule.enabled }) }), {
    title: rule.enabled ? 'Rule disabled' : 'Rule enabled',
    message: rule.name,
  });

const backToDryRun = (rule) =>
  act(rule, () => api(`/api/automation/rules/${rule.id}/dry-run-toggle`, { method: 'POST', body: { dry_run: true } }), {
    title: 'Back in dry-run',
    message: `${rule.name} only logs what it would do.`,
  });

const askLive = (rule) => {
  confirm.value = { kind: 'live', rule };
};

async function runConfirmed() {
  const { kind, rule } = confirm.value;
  confirmBusy.value = true;
  if (kind === 'live') {
    await act(rule, () => api(`/api/automation/rules/${rule.id}/dry-run-toggle`, { method: 'POST', body: { dry_run: false } }), { title: 'Rule is live', message: `${rule.name} now acts for real.` });
  } else if (kind === 'delete') {
    await act(rule, () => api(`/api/automation/rules/${rule.id}`, { method: 'DELETE' }), { title: 'Rule deleted', message: rule.name });
  } else {
    await act(rule, () => api(`/api/automation/rules/${rule.id}/reset-breaker`, { method: 'POST' }), { title: 'Circuit breaker reset', message: rule.name });
  }
  confirmBusy.value = false;
  confirm.value = null;
}

onMounted(() => {
  load();
  timer = setInterval(() => {
    if (!document.hidden && !wizard.value && !confirm.value) load();
  }, 30000);
});
onBeforeUnmount(() => {
  clearInterval(timer);
  loadSeq += 1;
});
</script>
