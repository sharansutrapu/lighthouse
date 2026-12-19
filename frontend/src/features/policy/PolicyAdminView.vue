<template>
  <div class="pol-page animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Policy Guardrails</h1>
        <p class="subtitle">
          Configure workload security profiles, allow-lists, declarative rules, team/project overrides, resource quotas, and simulate Compose definitions.
        </p>
      </div>
      <div class="pol-row">
        <button type="button" class="pol-btn" :disabled="loading" @click="loadAll">
          {{ loading ? 'Loading…' : 'Refresh' }}
        </button>
      </div>
    </div>

    <div class="pol-tabs" role="tablist" aria-label="Policy sections" @keydown="onTabKey">
      <button
        v-for="t in tabs"
        :id="`pol-tab-${t.id}`"
        :key="t.id"
        type="button"
        class="pol-tab"
        role="tab"
        :aria-selected="tab === t.id"
        :aria-controls="`pol-panel-${t.id}`"
        :tabindex="tab === t.id ? 0 : -1"
        @click="tab = t.id"
      >
        {{ t.label }}
      </button>
    </div>

    <p v-if="error" class="pol-state pol-state-error" role="alert">{{ error }}</p>

    <!-- 1. Profiles & Allow-lists -->
    <section v-if="tab === 'profiles'" id="pol-panel-profiles" role="tabpanel" aria-labelledby="pol-tab-profiles" class="pol-panel">
      <div class="pol-head">
        <h2>Security Profile & Allow-Lists</h2>
        <button type="button" class="pol-btn pol-btn-primary" :disabled="savingConfig || loading" @click="saveConfig">
          {{ savingConfig ? 'Saving…' : 'Save Configuration' }}
        </button>
      </div>

      <div class="pol-grid">
        <label
          v-for="p in POLICY_PROFILES"
          :key="p.id"
          class="pol-card"
          :class="{ selected: configForm.profile === p.id }"
          style="cursor: pointer;"
        >
          <div class="pol-row" style="justify-content: space-between;">
            <strong>{{ p.label }}</strong>
            <input type="radio" name="policy-profile" :value="p.id" v-model="configForm.profile" />
          </div>
          <span class="pol-muted" style="margin: 0;">{{ p.summary }}</span>
        </label>
      </div>

      <div class="pol-grid" style="margin-top: 1rem;">
        <div class="pol-card">
          <label class="pol-row" style="cursor: pointer;">
            <input type="checkbox" v-model="configForm.admin_exempt" />
            <strong>Exempt administrators from deny rules</strong>
          </label>
          <p class="pol-muted" style="margin: 0;">
            When disabled, even administrators must use time-boxed break-glass elevation to bypass deny rules.
          </p>
        </div>
        <div class="pol-card">
          <label class="pol-row" style="cursor: pointer;">
            <input type="checkbox" v-model="configForm.team_approvers" />
            <strong>Allow owning-team members to approve requests</strong>
          </label>
          <p class="pol-muted" style="margin: 0;">
            Lets non-requester teammates approve pending approval requests for their team's resources.
          </p>
        </div>
      </div>

      <div class="pol-grid" style="margin-top: 1rem;">
        <div class="pol-card">
          <label for="pol-bind-allow"><strong>Host Bind Path Allow-list</strong> (one prefix per line, empty = unrestricted except dangerous host paths)</label>
          <textarea
            id="pol-bind-allow"
            v-model="configForm.hostBindText"
            rows="4"
            class="pol-textarea"
            placeholder="/srv/apps&#10;/data/containers"
          ></textarea>
        </div>
        <div class="pol-card">
          <label for="pol-reg-allow"><strong>Image Registry Allow-list</strong> (one registry host per line, empty = all registries)</label>
          <textarea
            id="pol-reg-allow"
            v-model="configForm.registryText"
            rows="4"
            class="pol-textarea"
            placeholder="ghcr.io&#10;docker.io"
          ></textarea>
        </div>
      </div>
    </section>

    <!-- 2. Rules & Overrides -->
    <section v-if="tab === 'rules'" id="pol-panel-rules" role="tabpanel" aria-labelledby="pol-tab-rules" class="pol-panel">
      <div class="pol-head">
        <h2>Policy Rules ({{ rules.length }})</h2>
        <button type="button" class="pol-btn pol-btn-primary" :aria-expanded="ruleModalOpen" @click="ruleModalOpen = !ruleModalOpen">
          {{ ruleModalOpen ? 'Close Rule Form' : '+ New Custom Rule' }}
        </button>
      </div>

      <form v-if="ruleModalOpen" class="pol-card" style="margin-bottom: 1rem;" @submit.prevent="createRule">
        <h3>Create Custom Declarative Rule</h3>
        <div class="pol-grid">
          <div>
            <label for="pol-rule-id">Rule ID *</label>
            <input id="pol-rule-id" v-model="newRule.id" class="pol-input" maxlength="80" placeholder="custom.no_root_user" />
          </div>
          <div>
            <label for="pol-rule-title">Title *</label>
            <input id="pol-rule-title" v-model="newRule.title" class="pol-input" maxlength="120" placeholder="Disallow root user" />
          </div>
          <div>
            <label for="pol-rule-effect">Effect *</label>
            <select id="pol-rule-effect" v-model="newRule.effect" class="pol-select">
              <option value="deny">deny</option>
              <option value="warn">warn</option>
              <option value="require_approval">require_approval</option>
            </select>
          </div>
          <div>
            <label for="pol-rule-applies">Applies To (comma-separated)</label>
            <input id="pol-rule-applies" v-model="newRule.appliesToText" class="pol-input" placeholder="create,update,compose" />
          </div>
        </div>
        <div class="pol-grid">
          <div>
            <label for="pol-rule-message">Message</label>
            <input id="pol-rule-message" v-model="newRule.message" class="pol-input" maxlength="500" placeholder="Workloads may not run as root." />
          </div>
          <div>
            <label for="pol-rule-remediation">Remediation</label>
            <input id="pol-rule-remediation" v-model="newRule.remediation" class="pol-input" maxlength="500" placeholder="Set user: 1000:1000" />
          </div>
        </div>
        <div>
          <label for="pol-rule-when">Condition JSON (<code>when</code>)</label>
          <textarea id="pol-rule-when" v-model="newRule.whenText" rows="4" class="pol-textarea" spellcheck="false"></textarea>
        </div>
        <p v-if="ruleError" class="pol-state pol-state-error" role="alert">{{ ruleError }}</p>
        <div class="pol-row">
          <button type="submit" class="pol-btn pol-btn-primary" :disabled="!!busyKey">{{ busyKey === 'rule:create' ? 'Saving…' : 'Save Custom Rule' }}</button>
        </div>
      </form>

      <p v-if="loading && !loaded" class="pol-state" role="status">Loading rules…</p>
      <table v-else class="pol-table">
        <thead>
          <tr><th scope="col">Rule</th><th scope="col">Effect</th><th scope="col">Applies To</th><th scope="col">Status</th><th scope="col">Actions</th></tr>
        </thead>
        <tbody>
          <tr v-for="r in rules" :key="r.id">
            <td>
              <strong>{{ r.title }}</strong><br />
              <code>{{ r.id }}</code>
              <span v-if="r.built_in" class="badge badge-dim" style="margin-left: 0.35rem;">built-in</span>
              <div class="pol-muted" style="margin: 0.2rem 0 0;">{{ r.message }}</div>
            </td>
            <td><span class="badge" :class="policyEffectClass(r.effect)">{{ r.effect }}</span></td>
            <td>{{ (r.applies_to || []).join(', ') || 'create, update, compose' }}</td>
            <td><span class="badge" :class="r.enabled ? 'badge-success' : 'badge-dim'">{{ r.enabled ? 'enabled' : 'disabled' }}</span></td>
            <td>
              <div class="pol-row">
                <template v-if="confirmKey === `rule:${r.id}:delete`">
                  <button type="button" class="pol-btn pol-btn-danger" :disabled="!!busyKey" @click="deleteRule(r.id)">
                    {{ busyKey === confirmKey ? 'Deleting…' : 'Confirm delete' }}
                  </button>
                  <button type="button" class="pol-btn" :disabled="!!busyKey" @click="confirmKey = ''">Cancel</button>
                </template>
                <template v-else>
                  <button type="button" class="pol-btn" :disabled="!!busyKey" @click="toggleRule(r)">
                    {{ busyKey === `rule:${r.id}:toggle` ? 'Saving…' : r.enabled ? 'Disable' : 'Enable' }}
                  </button>
                  <button v-if="!r.built_in" type="button" class="pol-btn pol-btn-danger" :disabled="!!busyKey" :aria-label="`Delete rule ${r.id}`" @click="confirmKey = `rule:${r.id}:delete`">Delete</button>
                </template>
              </div>
            </td>
          </tr>
        </tbody>
      </table>

      <h3 style="margin-top: 1.5rem;">Team, Project & Environment Overrides</h3>
      <form class="pol-row" style="margin-bottom: 0.75rem;" @submit.prevent="saveOverride">
        <select v-model="newOverride.scope_type" class="pol-select" style="max-width: 150px;" aria-label="Override scope type">
          <option value="team">team</option>
          <option value="project">project</option>
          <option value="env">env</option>
          <option value="project_env">project_env</option>
        </select>
        <input v-model="newOverride.scope_value" class="pol-input" style="max-width: 190px;" maxlength="128" placeholder="Scope value (e.g. prod)" aria-label="Override scope value" />
        <select v-model="newOverride.rule_id" class="pol-select" style="max-width: 240px;" aria-label="Rule to override">
          <option value="">Select rule…</option>
          <option v-for="r in rules" :key="r.id" :value="r.id">{{ r.id }}</option>
        </select>
        <select v-model="newOverride.enabled" class="pol-select" style="max-width: 130px;" aria-label="Override enabled state">
          <option :value="true">Enabled</option>
          <option :value="false">Disabled</option>
        </select>
        <select v-model="newOverride.effect" class="pol-select" style="max-width: 160px;" aria-label="Override effect">
          <option value="">Inherit effect</option>
          <option value="deny">deny</option>
          <option value="warn">warn</option>
          <option value="require_approval">require_approval</option>
        </select>
        <button type="submit" class="pol-btn pol-btn-primary" :disabled="!!busyKey">{{ busyKey === 'override:save' ? 'Saving…' : 'Add / Update Override' }}</button>
      </form>
      <p v-if="overrideError" class="pol-state pol-state-error" role="alert">{{ overrideError }}</p>

      <table v-if="overrides.length" class="pol-table">
        <thead>
          <tr><th scope="col">Scope</th><th scope="col">Rule</th><th scope="col">Enabled</th><th scope="col">Effect</th><th scope="col"><span class="pol-sr-only">Actions</span></th></tr>
        </thead>
        <tbody>
          <tr v-for="ov in overrides" :key="ov.id">
            <td><span class="badge badge-dim">{{ ov.scope_type }}</span> {{ ov.scope_value }}</td>
            <td><code>{{ ov.rule_id }}</code></td>
            <td>{{ ov.enabled === null || ov.enabled === undefined ? 'inherit' : (ov.enabled ? 'enabled' : 'disabled') }}</td>
            <td>{{ ov.effect || 'inherit' }}</td>
            <td>
              <div class="pol-row">
                <template v-if="confirmKey === `override:${ov.id}:delete`">
                  <button type="button" class="pol-btn pol-btn-danger" :disabled="!!busyKey" @click="deleteOverride(ov.id)">
                    {{ busyKey === confirmKey ? 'Removing…' : 'Confirm remove' }}
                  </button>
                  <button type="button" class="pol-btn" :disabled="!!busyKey" @click="confirmKey = ''">Cancel</button>
                </template>
                <button v-else type="button" class="pol-btn pol-btn-danger" :disabled="!!busyKey" @click="confirmKey = `override:${ov.id}:delete`">Remove</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else-if="loaded" class="pol-state">No team, project, or environment overrides configured.</p>
    </section>

    <!-- 3. Team Quotas -->
    <section v-if="tab === 'quotas'" id="pol-panel-quotas" role="tabpanel" aria-labelledby="pol-tab-quotas" class="pol-panel">
      <div class="pol-head">
        <h2>Team Resource Quotas</h2>
        <span class="pol-muted" style="margin: 0;">0 means unlimited for that dimension.</span>
      </div>
      <p v-if="loading && !loaded" class="pol-state" role="status">Loading quotas…</p>
      <p v-else-if="!quotas.length" class="pol-state">No teams exist yet. Create teams in Admin → Teams to assign quotas.</p>
      <table v-else class="pol-table">
        <thead>
          <tr>
            <th scope="col">Team</th>
            <th scope="col">Containers</th>
            <th scope="col">Memory (MB)</th>
            <th scope="col">CPU (Cores)</th>
            <th scope="col">Volumes</th>
            <th scope="col"><span class="pol-sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="q in quotas" :key="q.team_id">
            <td><strong>{{ q.team_name }}</strong></td>
            <td>
              <div>{{ formatQuotaUsage(q.containers_used, q.max_containers) }}</div>
              <input type="number" min="0" step="1" class="pol-input pol-quota-input" :aria-label="`Max containers for ${q.team_name}`" v-model.number="quotaEdits[q.team_id].max_containers" />
            </td>
            <td>
              <div>{{ formatQuotaUsage(q.memory_mb_used, q.max_memory_mb, 'MB') }}</div>
              <input type="number" min="0" step="1" class="pol-input pol-quota-input" :aria-label="`Max memory in MB for ${q.team_name}`" v-model.number="quotaEdits[q.team_id].max_memory_mb" />
            </td>
            <td>
              <div>{{ formatQuotaUsage(q.cpu_cores_used, q.max_cpu_cores, 'cores') }}</div>
              <input type="number" min="0" step="0.25" class="pol-input pol-quota-input" :aria-label="`Max CPU cores for ${q.team_name}`" v-model.number="quotaEdits[q.team_id].max_cpu_cores" />
            </td>
            <td>
              <div>{{ formatQuotaUsage(q.volumes_used, q.max_volumes) }}</div>
              <input type="number" min="0" step="1" class="pol-input pol-quota-input" :aria-label="`Max volumes for ${q.team_name}`" v-model.number="quotaEdits[q.team_id].max_volumes" />
            </td>
            <td>
              <button type="button" class="pol-btn pol-btn-primary" :disabled="!!busyKey" @click="saveQuota(q.team_id)">
                {{ busyKey === `quota:${q.team_id}` ? 'Saving…' : 'Save' }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <!-- 4. Simulator -->
    <section v-if="tab === 'simulate'" id="pol-panel-simulate" role="tabpanel" aria-labelledby="pol-tab-simulate" class="pol-panel">
      <div class="pol-head">
        <h2>Compose Policy Simulator</h2>
        <button type="button" class="pol-btn pol-btn-primary" :disabled="simBusy || !simForm.compose_content.trim()" @click="runSim">
          {{ simBusy ? 'Simulating…' : 'Simulate Policy' }}
        </button>
      </div>
      <div class="pol-grid">
        <div class="pol-span-2">
          <label for="pol-sim-compose"><strong>docker-compose.yml</strong></label>
          <textarea id="pol-sim-compose" v-model="simForm.compose_content" rows="10" class="pol-textarea" spellcheck="false"></textarea>
        </div>
        <div>
          <label for="pol-sim-env"><strong>.env (optional)</strong></label>
          <textarea id="pol-sim-env" v-model="simForm.env_content" rows="4" class="pol-textarea" spellcheck="false" placeholder="PORT=8080"></textarea>
          <div style="margin-top: 0.5rem;">
            <label for="pol-sim-project">Project override (optional)</label>
            <input id="pol-sim-project" v-model="simForm.project" class="pol-input" placeholder="e.g. billing" />
          </div>
          <div style="margin-top: 0.5rem;">
            <label for="pol-sim-env-name">Environment override (optional)</label>
            <input id="pol-sim-env-name" v-model="simForm.environment" class="pol-input" placeholder="dev | staging | prod" />
          </div>
        </div>
      </div>

      <p v-if="simError" class="pol-state pol-state-error" style="margin-top: 0.75rem;" role="alert">{{ simError }}</p>
      <div v-if="simResult" style="margin-top: 1rem;" aria-live="polite">
        <div class="pol-row">
          <span class="badge" :class="policyEffectClass(simResult.decision)">{{ simResult.decision }}</span>
          <strong>{{ policyDecisionSummary(simResult) }}</strong>
        </div>
        <ul v-if="(simResult.violations || []).length || (simResult.approval_triggers || []).length || (simResult.warnings || []).length" class="pol-findings">
          <li v-for="(v, i) in [...(simResult.violations || []), ...(simResult.approval_triggers || []), ...(simResult.warnings || [])]" :key="i" class="pol-finding">
            <span class="badge" :class="policyEffectClass(v.effect)">{{ v.effect }}</span>
            <div>
              <strong>{{ v.workload ? `[${v.workload}] ` : '' }}{{ v.message }}</strong>
              <code> ({{ v.rule_id }})</code>
              <span v-if="v.remediation" class="pol-remediation">Remediation: {{ v.remediation }}</span>
            </div>
          </li>
        </ul>
      </div>
    </section>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import {
  POLICY_PROFILES,
  buildQuotaBody,
  formatQuotaUsage,
  policyDecisionSummary,
  policyEffectClass,
  validateRuleDraft,
} from './helpers.js';
import './policy.css';

const tabs = [
  { id: 'profiles', label: 'Profiles & Allow-lists' },
  { id: 'rules', label: 'Rules & Overrides' },
  { id: 'quotas', label: 'Team Quotas' },
  { id: 'simulate', label: 'Compose Simulator' },
];

const tab = ref('profiles');
const loading = ref(true);
const loaded = ref(false);
const error = ref('');
const savingConfig = ref(false);
// Which action is waiting for a second click, and which one is running.
const confirmKey = ref('');
const busyKey = ref('');

const configForm = reactive({
  profile: 'balanced',
  admin_exempt: false,
  team_approvers: false,
  hostBindText: '',
  registryText: '',
});

const rules = ref([]);
const overrides = ref([]);
const quotas = ref([]);
const quotaEdits = reactive({});

const ruleModalOpen = ref(false);
const ruleError = ref('');
const overrideError = ref('');
const newRule = reactive({
  id: '',
  title: '',
  effect: 'deny',
  appliesToText: 'create,update,compose',
  message: '',
  remediation: '',
  whenText: '{\n  "field": "user",\n  "op": "in",\n  "value": ["root", "0"]\n}',
});

const newOverride = reactive({
  scope_type: 'env',
  scope_value: '',
  rule_id: '',
  enabled: true,
  effect: '',
});

const simBusy = ref(false);
const simError = ref('');
const simResult = ref(null);
const simForm = reactive({
  compose_content: 'services:\n  web:\n    image: nginx:1.25\n    mem_limit: 256m\n',
  env_content: '',
  project: '',
  environment: '',
});

const onTabKey = (event) => {
  const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
  if (!step) return;
  event.preventDefault();
  const index = tabs.findIndex((t) => t.id === tab.value);
  const next = tabs[(index + step + tabs.length) % tabs.length];
  tab.value = next.id;
  confirmKey.value = '';
  document.getElementById(`pol-tab-${next.id}`)?.focus();
};

let loadSeq = 0;
let simSeq = 0;

// Each part reloads on its own, so changing a rule never throws away
// edits made on another tab (an unsaved profile, a half-typed quota).
const loadConfig = async () => {
  const res = await api('/api/policy/config');
  if (!res.ok) {
    error.value = res.error;
    return false;
  }
  configForm.profile = res.data?.profile || 'balanced';
  configForm.admin_exempt = !!res.data?.admin_exempt;
  configForm.team_approvers = !!res.data?.team_approvers;
  configForm.hostBindText = (res.data?.host_bind_allowlist || []).join('\n');
  configForm.registryText = (res.data?.registry_allowlist || []).join('\n');
  return true;
};

const loadRules = async () => {
  const res = await api('/api/policy/rules');
  if (res.ok) rules.value = res.data || [];
  else error.value = error.value || res.error;
};

const loadOverrides = async () => {
  const res = await api('/api/policy/overrides');
  if (res.ok) overrides.value = res.data || [];
  else error.value = error.value || res.error;
};

const loadQuotas = async ({ resetEdits = false, only = null } = {}) => {
  const res = await api('/api/policy/quotas');
  if (!res.ok) {
    error.value = error.value || res.error;
    return;
  }
  quotas.value = res.data || [];
  for (const q of quotas.value) {
    if (!resetEdits && quotaEdits[q.team_id] && q.team_id !== only) continue;
    quotaEdits[q.team_id] = {
      max_containers: q.max_containers || 0,
      max_memory_mb: q.max_memory_mb || 0,
      max_cpu_cores: q.max_cpu_cores || 0,
      max_volumes: q.max_volumes || 0,
    };
  }
};

const loadAll = async () => {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  await Promise.all([loadConfig(), loadRules(), loadOverrides(), loadQuotas({ resetEdits: true })]);
  if (seq !== loadSeq) return;
  loaded.value = true;
  loading.value = false;
};

// guarded runs one mutation at a time and tells the person how it ended.
const guarded = async (key, request, onSuccess) => {
  if (busyKey.value) return null;
  busyKey.value = key;
  const res = await request();
  busyKey.value = '';
  confirmKey.value = '';
  if (!res.ok) {
    showToast('Failed', res.error, 'error');
    return res;
  }
  await onSuccess(res);
  return res;
};

const saveConfig = async () => {
  if (savingConfig.value) return;
  savingConfig.value = true;
  const host_bind_allowlist = configForm.hostBindText.split('\n').map((s) => s.trim()).filter(Boolean);
  const registry_allowlist = configForm.registryText.split('\n').map((s) => s.trim()).filter(Boolean);
  const res = await api('/api/policy/config', {
    method: 'PUT',
    body: {
      profile: configForm.profile,
      admin_exempt: configForm.admin_exempt,
      team_approvers: configForm.team_approvers,
      host_bind_allowlist,
      registry_allowlist,
    },
  });
  savingConfig.value = false;
  if (!res.ok) {
    showToast('Policy Error', res.error, 'error');
    return;
  }
  showToast('Policy Updated', `Active profile: ${res.data.profile}`, 'success');
  await Promise.all([loadConfig(), loadRules()]);
};

const createRule = async () => {
  if (busyKey.value) return;
  ruleError.value = '';
  const msg = validateRuleDraft({ ...newRule, when: newRule.whenText });
  if (msg) {
    ruleError.value = msg;
    return;
  }
  const applies_to = newRule.appliesToText.split(',').map((s) => s.trim()).filter(Boolean);
  busyKey.value = 'rule:create';
  const res = await api('/api/policy/rules', {
    method: 'POST',
    body: {
      id: newRule.id.trim(),
      title: newRule.title.trim(),
      effect: newRule.effect,
      enabled: true,
      applies_to,
      message: newRule.message.trim() || newRule.title.trim(),
      remediation: newRule.remediation.trim(),
      when: JSON.parse(newRule.whenText),
    },
  });
  busyKey.value = '';
  if (!res.ok) {
    ruleError.value = res.error;
    return;
  }
  ruleModalOpen.value = false;
  newRule.id = '';
  newRule.title = '';
  newRule.message = '';
  newRule.remediation = '';
  showToast('Rule Created', res.data.id, 'success');
  await loadRules();
};

const toggleRule = (r) =>
  guarded(
    `rule:${r.id}:toggle`,
    () => api(`/api/policy/rules/${encodeURIComponent(r.id)}`, { method: 'PUT', body: { ...r, enabled: !r.enabled } }),
    () => loadRules(),
  );

const deleteRule = (id) =>
  guarded(
    `rule:${id}:delete`,
    () => api(`/api/policy/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    async () => {
      showToast('Rule Deleted', id, 'success');
      await Promise.all([loadRules(), loadOverrides()]);
    },
  );

const saveOverride = async () => {
  overrideError.value = '';
  if (!newOverride.scope_value.trim()) {
    overrideError.value = 'Enter the team, project or environment the override applies to.';
    return;
  }
  if (!newOverride.rule_id) {
    overrideError.value = 'Select the rule to override.';
    return;
  }
  await guarded(
    'override:save',
    () => api('/api/policy/overrides', { method: 'PUT', body: { ...newOverride, scope_value: newOverride.scope_value.trim() } }),
    async () => {
      showToast('Override Saved', `${newOverride.rule_id} · ${newOverride.scope_type}: ${newOverride.scope_value.trim()}`, 'success');
      newOverride.scope_value = '';
      await loadOverrides();
    },
  );
};

const deleteOverride = (id) =>
  guarded(
    `override:${id}:delete`,
    () => api(`/api/policy/overrides/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    () => loadOverrides(),
  );

const saveQuota = async (teamId) => {
  const { body, error: invalid } = buildQuotaBody(quotaEdits[teamId]);
  if (invalid) {
    showToast('Check the quota', invalid, 'error');
    return;
  }
  await guarded(
    `quota:${teamId}`,
    () => api(`/api/policy/quotas/${encodeURIComponent(teamId)}`, { method: 'PUT', body }),
    async () => {
      showToast('Quota Saved', 'Updated team resource ceilings', 'success');
      await loadQuotas({ only: teamId });
    },
  );
};

const runSim = async () => {
  if (simBusy.value) return;
  const seq = ++simSeq;
  simBusy.value = true;
  simError.value = '';
  const res = await api('/api/policy/simulate', { method: 'POST', body: simForm });
  if (seq !== simSeq) return;
  simBusy.value = false;
  if (!res.ok) {
    simError.value = res.error;
    simResult.value = null;
    return;
  }
  simResult.value = res.data;
};

onMounted(loadAll);
onBeforeUnmount(() => {
  loadSeq += 1;
  simSeq += 1;
});
</script>
