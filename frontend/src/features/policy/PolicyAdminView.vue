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

    <div class="pol-tabs" role="tablist" aria-label="Policy sections">
      <button
        v-for="t in tabs"
        :key="t.id"
        type="button"
        class="pol-tab"
        role="tab"
        :aria-selected="tab === t.id"
        @click="tab = t.id"
      >
        {{ t.label }}
      </button>
    </div>

    <p v-if="error" class="pol-state pol-state-error" role="alert">{{ error }}</p>

    <!-- 1. Profiles & Allow-lists -->
    <section v-if="tab === 'profiles'" class="pol-panel">
      <div class="pol-head">
        <h2>Security Profile & Allow-Lists</h2>
        <button type="button" class="pol-btn pol-btn-primary" :disabled="savingConfig" @click="saveConfig">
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
    <section v-if="tab === 'rules'" class="pol-panel">
      <div class="pol-head">
        <h2>Policy Rules ({{ rules.length }})</h2>
        <button type="button" class="pol-btn pol-btn-primary" @click="ruleModalOpen = !ruleModalOpen">
          {{ ruleModalOpen ? 'Close Rule Form' : '+ New Custom Rule' }}
        </button>
      </div>

      <div v-if="ruleModalOpen" class="pol-card" style="margin-bottom: 1rem;">
        <h3>Create Custom Declarative Rule</h3>
        <div class="pol-grid">
          <div>
            <label>Rule ID *</label>
            <input v-model="newRule.id" class="pol-input" placeholder="custom.no_root_user" />
          </div>
          <div>
            <label>Title *</label>
            <input v-model="newRule.title" class="pol-input" placeholder="Disallow root user" />
          </div>
          <div>
            <label>Effect *</label>
            <select v-model="newRule.effect" class="pol-select">
              <option value="deny">deny</option>
              <option value="warn">warn</option>
              <option value="require_approval">require_approval</option>
            </select>
          </div>
          <div>
            <label>Applies To (comma-separated)</label>
            <input v-model="newRule.appliesToText" class="pol-input" placeholder="create,update,compose" />
          </div>
        </div>
        <div class="pol-grid">
          <div>
            <label>Message</label>
            <input v-model="newRule.message" class="pol-input" placeholder="Workloads may not run as root." />
          </div>
          <div>
            <label>Remediation</label>
            <input v-model="newRule.remediation" class="pol-input" placeholder="Set user: 1000:1000" />
          </div>
        </div>
        <div>
          <label>Condition JSON (<code>when</code>)</label>
          <textarea v-model="newRule.whenText" rows="4" class="pol-textarea"></textarea>
        </div>
        <p v-if="ruleError" class="pol-state pol-state-error">{{ ruleError }}</p>
        <div class="pol-row">
          <button type="button" class="pol-btn pol-btn-primary" @click="createRule">Save Custom Rule</button>
        </div>
      </div>

      <table class="pol-table">
        <thead>
          <tr><th>Rule</th><th>Effect</th><th>Applies To</th><th>Status</th><th>Actions</th></tr>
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
                <button type="button" class="pol-btn" @click="toggleRule(r)">{{ r.enabled ? 'Disable' : 'Enable' }}</button>
                <button v-if="!r.built_in" type="button" class="pol-btn pol-btn-danger" @click="deleteRule(r.id)">Delete</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>

      <h3 style="margin-top: 1.5rem;">Team, Project & Environment Overrides</h3>
      <div class="pol-row" style="margin-bottom: 0.75rem;">
        <select v-model="newOverride.scope_type" class="pol-select" style="max-width: 150px;">
          <option value="team">team</option>
          <option value="project">project</option>
          <option value="env">env</option>
          <option value="project_env">project_env</option>
        </select>
        <input v-model="newOverride.scope_value" class="pol-input" style="max-width: 190px;" placeholder="Scope value (e.g. prod)" />
        <select v-model="newOverride.rule_id" class="pol-select" style="max-width: 240px;">
          <option value="">Select rule…</option>
          <option v-for="r in rules" :key="r.id" :value="r.id">{{ r.id }}</option>
        </select>
        <select v-model="newOverride.enabled" class="pol-select" style="max-width: 130px;">
          <option :value="true">Enabled</option>
          <option :value="false">Disabled</option>
        </select>
        <select v-model="newOverride.effect" class="pol-select" style="max-width: 160px;">
          <option value="">Inherit effect</option>
          <option value="deny">deny</option>
          <option value="warn">warn</option>
          <option value="require_approval">require_approval</option>
        </select>
        <button type="button" class="pol-btn pol-btn-primary" @click="saveOverride">Add / Update Override</button>
      </div>

      <table v-if="overrides.length" class="pol-table">
        <thead>
          <tr><th>Scope</th><th>Rule</th><th>Enabled</th><th>Effect</th><th></th></tr>
        </thead>
        <tbody>
          <tr v-for="ov in overrides" :key="ov.id">
            <td><span class="badge badge-dim">{{ ov.scope_type }}</span> {{ ov.scope_value }}</td>
            <td><code>{{ ov.rule_id }}</code></td>
            <td>{{ ov.enabled === null || ov.enabled === undefined ? 'inherit' : (ov.enabled ? 'enabled' : 'disabled') }}</td>
            <td>{{ ov.effect || 'inherit' }}</td>
            <td><button type="button" class="pol-btn pol-btn-danger" @click="deleteOverride(ov.id)">Remove</button></td>
          </tr>
        </tbody>
      </table>
      <p v-else class="pol-state">No team, project, or environment overrides configured.</p>
    </section>

    <!-- 3. Team Quotas -->
    <section v-if="tab === 'quotas'" class="pol-panel">
      <div class="pol-head">
        <h2>Team Resource Quotas</h2>
        <span class="pol-muted" style="margin: 0;">0 means unlimited for that dimension.</span>
      </div>
      <p v-if="!quotas.length" class="pol-state">No teams exist yet. Create teams in Admin → Teams to assign quotas.</p>
      <table v-else class="pol-table">
        <thead>
          <tr>
            <th>Team</th>
            <th>Containers</th>
            <th>Memory (MB)</th>
            <th>CPU (Cores)</th>
            <th>Volumes</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="q in quotas" :key="q.team_id">
            <td><strong>{{ q.team_name }}</strong></td>
            <td>
              <div>{{ formatQuotaUsage(q.containers_used, q.max_containers) }}</div>
              <input type="number" min="0" class="pol-input" style="max-width: 110px; margin-top: 0.25rem;" v-model.number="quotaEdits[q.team_id].max_containers" />
            </td>
            <td>
              <div>{{ formatQuotaUsage(q.memory_mb_used, q.max_memory_mb, 'MB') }}</div>
              <input type="number" min="0" class="pol-input" style="max-width: 110px; margin-top: 0.25rem;" v-model.number="quotaEdits[q.team_id].max_memory_mb" />
            </td>
            <td>
              <div>{{ formatQuotaUsage(q.cpu_cores_used, q.max_cpu_cores, 'cores') }}</div>
              <input type="number" min="0" step="0.25" class="pol-input" style="max-width: 110px; margin-top: 0.25rem;" v-model.number="quotaEdits[q.team_id].max_cpu_cores" />
            </td>
            <td>
              <div>{{ formatQuotaUsage(q.volumes_used, q.max_volumes) }}</div>
              <input type="number" min="0" class="pol-input" style="max-width: 110px; margin-top: 0.25rem;" v-model.number="quotaEdits[q.team_id].max_volumes" />
            </td>
            <td>
              <button type="button" class="pol-btn pol-btn-primary" @click="saveQuota(q.team_id)">Save</button>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <!-- 4. Simulator -->
    <section v-if="tab === 'simulate'" class="pol-panel">
      <div class="pol-head">
        <h2>Compose Policy Simulator</h2>
        <button type="button" class="pol-btn pol-btn-primary" :disabled="simBusy" @click="runSim">
          {{ simBusy ? 'Simulating…' : 'Simulate Policy' }}
        </button>
      </div>
      <div class="pol-grid">
        <div style="grid-column: span 2;">
          <label for="pol-sim-compose"><strong>docker-compose.yml</strong></label>
          <textarea id="pol-sim-compose" v-model="simForm.compose_content" rows="10" class="pol-textarea"></textarea>
        </div>
        <div>
          <label for="pol-sim-env"><strong>.env (optional)</strong></label>
          <textarea id="pol-sim-env" v-model="simForm.env_content" rows="4" class="pol-textarea" placeholder="PORT=8080"></textarea>
          <div style="margin-top: 0.5rem;">
            <label>Project override (optional)</label>
            <input v-model="simForm.project" class="pol-input" placeholder="e.g. billing" />
          </div>
          <div style="margin-top: 0.5rem;">
            <label>Environment override (optional)</label>
            <input v-model="simForm.environment" class="pol-input" placeholder="dev | staging | prod" />
          </div>
        </div>
      </div>

      <p v-if="simError" class="pol-state pol-state-error" style="margin-top: 0.75rem;">{{ simError }}</p>
      <div v-if="simResult" style="margin-top: 1rem;">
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
import { ref, reactive, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import {
  POLICY_PROFILES,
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
const loading = ref(false);
const error = ref('');
const savingConfig = ref(false);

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

const loadAll = async () => {
  loading.value = true;
  error.value = '';
  const [cfgRes, rulesRes, ovRes, qRes] = await Promise.all([
    api('/api/policy/config'),
    api('/api/policy/rules'),
    api('/api/policy/overrides'),
    api('/api/policy/quotas'),
  ]);
  if (!cfgRes.ok) {
    error.value = cfgRes.error;
    loading.value = false;
    return;
  }
  configForm.profile = cfgRes.data.profile || 'balanced';
  configForm.admin_exempt = !!cfgRes.data.admin_exempt;
  configForm.team_approvers = !!cfgRes.data.team_approvers;
  configForm.hostBindText = (cfgRes.data.host_bind_allowlist || []).join('\n');
  configForm.registryText = (cfgRes.data.registry_allowlist || []).join('\n');

  if (rulesRes.ok) rules.value = rulesRes.data || [];
  if (ovRes.ok) overrides.value = ovRes.data || [];
  if (qRes.ok) {
    quotas.value = qRes.data || [];
    for (const q of quotas.value) {
      quotaEdits[q.team_id] = {
        max_containers: q.max_containers || 0,
        max_memory_mb: q.max_memory_mb || 0,
        max_cpu_cores: q.max_cpu_cores || 0,
        max_volumes: q.max_volumes || 0,
      };
    }
  }
  loading.value = false;
};

const saveConfig = async () => {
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
  await loadAll();
};

const createRule = async () => {
  ruleError.value = '';
  const msg = validateRuleDraft({ ...newRule, when: newRule.whenText });
  if (msg) {
    ruleError.value = msg;
    return;
  }
  const applies_to = newRule.appliesToText.split(',').map((s) => s.trim()).filter(Boolean);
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
  if (!res.ok) {
    ruleError.value = res.error;
    return;
  }
  ruleModalOpen.value = false;
  showToast('Rule Created', res.data.id, 'success');
  await loadAll();
};

const toggleRule = async (r) => {
  const res = await api(`/api/policy/rules/${encodeURIComponent(r.id)}`, {
    method: 'PUT',
    body: { ...r, enabled: !r.enabled },
  });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else await loadAll();
};

const deleteRule = async (id) => {
  const res = await api(`/api/policy/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else await loadAll();
};

const saveOverride = async () => {
  const res = await api('/api/policy/overrides', { method: 'PUT', body: newOverride });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else {
    newOverride.scope_value = '';
    await loadAll();
  }
};

const deleteOverride = async (id) => {
  const res = await api(`/api/policy/overrides/${id}`, { method: 'DELETE' });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else await loadAll();
};

const saveQuota = async (teamId) => {
  const res = await api(`/api/policy/quotas/${teamId}`, { method: 'PUT', body: quotaEdits[teamId] });
  if (!res.ok) showToast('Failed', res.error, 'error');
  else {
    showToast('Quota Saved', 'Updated team resource ceilings', 'success');
    await loadAll();
  }
};

const runSim = async () => {
  simBusy.value = true;
  simError.value = '';
  const res = await api('/api/policy/simulate', { method: 'POST', body: simForm });
  simBusy.value = false;
  if (!res.ok) {
    simError.value = res.error;
    simResult.value = null;
    return;
  }
  simResult.value = res.data;
};

onMounted(loadAll);
</script>
