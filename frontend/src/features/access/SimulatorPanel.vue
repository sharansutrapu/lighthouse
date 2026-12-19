<template>
  <div class="acc-sim">
    <div class="acc-panel">
      <h2>Pattern list</h2>
      <p class="acc-dim" style="margin: 0 0 0.85rem;">
        Try a visibility pattern list against today's containers before saving it on an account or a team. Nothing is
        changed or run. A plain pattern such as <code>web</code> must match the whole name; a pattern that starts with
        <code>^</code> or ends with <code>$</code> is a regular expression.
      </p>

      <div class="acc-form-grid">
        <div class="acc-field acc-span">
          <label for="sim-user">Start from an account (optional)</label>
          <select id="sim-user" v-model="fromUserId" class="acc-input" :disabled="loading" @change="startFromUser">
            <option value="">None: start from scratch</option>
            <option v-for="u in users" :key="u.id" :value="u.id">{{ u.username }}{{ u.team ? ` (team ${u.team})` : '' }}</option>
          </select>
          <span class="acc-field-help">Loads the account's current patterns so the result shows what would change.</span>
        </div>

        <div class="acc-field acc-span">
          <label for="sim-text">Allowed container patterns, separated by commas</label>
          <textarea
            id="sim-text"
            v-model="text"
            class="acc-input acc-mono"
            rows="4"
            spellcheck="false"
            placeholder="web, db-*, ^api-.+$"
            :aria-invalid="textProblem ? 'true' : 'false'"
            :aria-describedby="textProblem ? 'sim-text-error' : undefined"
            @keydown.ctrl.enter.prevent="simulate"
            @keydown.meta.enter.prevent="simulate"
          ></textarea>
          <span v-if="textProblem" id="sim-text-error" class="acc-field-error">{{ textProblem }}</span>
          <span v-else class="acc-field-help">{{ plural(patternCount, 'pattern') }} · Ctrl+Enter runs the simulation</span>
        </div>

        <label class="acc-check">
          <input v-model="restricted" type="checkbox" />
          Restricted access (the account's own switch)
        </label>

        <div class="acc-field">
          <label for="sim-team">Team</label>
          <select id="sim-team" v-model="teamId" class="acc-input">
            <option value="">No team</option>
            <option v-for="t in teams" :key="t.id" :value="t.id">{{ t.name }}</option>
          </select>
        </div>
      </div>

      <div class="acc-modal-actions">
        <button class="acc-btn" type="button" :disabled="loading" @click="reset">Reset</button>
        <button class="acc-btn acc-btn-primary" type="button" :disabled="loading || !!textProblem" @click="simulate">
          {{ loading ? 'Simulating…' : 'Simulate' }}
        </button>
      </div>
    </div>

    <div v-if="error" class="acc-banner acc-error" role="alert">{{ error }}</div>

    <section v-if="result" class="acc-panel" aria-live="polite" aria-labelledby="sim-summary">
      <h2 id="sim-summary">{{ summary }}</h2>

      <div v-if="result.inventory_problem" class="acc-banner acc-error" role="alert" style="margin-bottom: 0.75rem;">{{ result.inventory_problem }}</div>
      <div v-if="result.partial" class="acc-banner" role="status" style="margin-bottom: 0.75rem;">
        Containers on {{ result.unavailable_nodes.join(', ') }} could not be listed, so they are missing below.
      </div>
      <div v-if="result.truncated" class="acc-banner" role="status" style="margin-bottom: 0.75rem;">
        Only part of the container list was checked within the size and time limits.
      </div>

      <template v-if="result.errors.length">
        <h3>Patterns that would be ignored</h3>
        <ul class="acc-findings" role="alert">
          <li v-for="(e, i) in result.errors" :key="i">
            <span class="badge badge-error">Ignored</span>
            <span><code>{{ e.pattern }}</code>: {{ e.message }}</span>
          </li>
        </ul>
      </template>

      <template v-if="result.warnings.length">
        <h3>Heads-up</h3>
        <ul class="acc-findings">
          <li v-for="(w, i) in result.warnings" :key="i">
            <span class="badge" :class="lintClass(w.severity)">{{ lintLabel(w.severity) }}</span>
            <span>
              {{ w.message }}
              <span v-if="w.examples && w.examples.length" class="acc-muted"> For example: {{ w.examples.join(', ') }}.</span>
            </span>
          </li>
        </ul>
      </template>
      <p v-else-if="!result.errors.length" class="acc-muted">Nothing suspicious found in these patterns.</p>

      <template v-if="diff">
        <h3>Compared with the account's current patterns</h3>
        <p v-if="diff.approximate" class="acc-muted">The lists are long, so this comparison covers only the containers listed below.</p>
        <p v-if="!diff.gained.length && !diff.lost.length" class="acc-dim">No container would be gained or lost.</p>
        <div v-else class="acc-columns">
          <div>
            <h4>Would gain access ({{ diff.gained.length }})</h4>
            <ul class="acc-names">
              <li v-for="c in diff.gained" :key="`${c.node_id}/${c.name}`">{{ c.name }}<span v-if="c.is_remote" class="acc-muted"> · {{ c.node_id }}</span></li>
              <li v-if="!diff.gained.length" class="acc-muted">None</li>
            </ul>
          </div>
          <div>
            <h4>Would lose access ({{ diff.lost.length }})</h4>
            <ul class="acc-names">
              <li v-for="c in diff.lost" :key="`${c.node_id}/${c.name}`">{{ c.name }}<span v-if="c.is_remote" class="acc-muted"> · {{ c.node_id }}</span></li>
              <li v-if="!diff.lost.length" class="acc-muted">None</li>
            </ul>
          </div>
        </div>
      </template>

      <h3>Containers</h3>
      <div class="acc-columns">
        <div>
          <h4>Visible ({{ result.matched_count }})</h4>
          <ul class="acc-names">
            <li v-for="c in result.matched" :key="`${c.node_id}/${c.name}`">
              {{ c.name }}
              <span v-if="c.is_remote" class="acc-muted"> · {{ c.node_id }}</span>
              <span v-if="c.is_platform" class="badge badge-warning">platform</span>
              <span v-if="c.matched_pattern" class="acc-muted acc-mono"> ← {{ c.matched_pattern }}</span>
            </li>
            <li v-if="!result.matched.length" class="acc-muted">None</li>
            <li v-if="result.matched_count > result.matched.length" class="acc-muted">…and {{ result.matched_count - result.matched.length }} more</li>
          </ul>
        </div>
        <div>
          <h4>Not visible ({{ result.unmatched_count }})</h4>
          <ul class="acc-names">
            <li v-for="c in result.unmatched" :key="`${c.node_id}/${c.name}`">
              {{ c.name }}<span v-if="c.is_remote" class="acc-muted"> · {{ c.node_id }}</span>
            </li>
            <li v-if="!result.unmatched.length" class="acc-muted">None</li>
            <li v-if="result.unmatched_count > result.unmatched.length" class="acc-muted">…and {{ result.unmatched_count - result.unmatched.length }} more</li>
          </ul>
        </div>
        <div v-if="result.hidden_count">
          <h4>Matched but hidden ({{ result.hidden_count }})</h4>
          <p class="acc-muted" style="margin: 0 0 0.3rem;">Listed in EXCLUDE_CONTAINERS, so nobody sees them.</p>
          <ul class="acc-names">
            <li v-for="c in result.hidden" :key="`${c.node_id}/${c.name}`">{{ c.name }}</li>
          </ul>
        </div>
      </div>

      <template v-if="result.patterns.length">
        <h3>Pattern by pattern</h3>
        <div class="acc-scroll">
          <table class="acc-table">
            <thead>
              <tr>
                <th scope="col">Pattern</th>
                <th scope="col">From</th>
                <th scope="col">Becomes</th>
                <th scope="col">Matches</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(p, i) in result.patterns" :key="i">
                <td class="acc-mono">{{ p.raw || '(none)' }}</td>
                <td>{{ patternSourceLabel(p.source, teamName) }}</td>
                <td class="acc-mono">{{ p.valid ? p.regex : '—' }}</td>
                <td>
                  <span v-if="!p.valid" class="badge badge-error">ignored</span>
                  <template v-else>{{ plural(p.match_count, 'container') }}</template>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </section>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { plural } from '../_shared/format.js';
import {
  splitPatterns,
  validatePatternText,
  buildSimulateBody,
  lintClass,
  lintLabel,
  diffAccess,
  simulationSummary,
  patternSourceLabel,
} from './helpers.js';
import './access.css';

// Previews a visibility pattern list: what it would match today, which
// patterns the server would skip, and where a pattern probably matches more or
// less than intended. Starting from an account also shows what would change.
const text = ref('');
const restricted = ref(true);
const teamId = ref('');
const fromUserId = ref('');
const users = ref([]);
const teams = ref([]);
const loading = ref(false);
const error = ref('');
const result = ref(null);
const baseline = ref(null);
let startSeq = 0;

const textProblem = computed(() => validatePatternText(text.value));
const patternCount = computed(() => splitPatterns(text.value).length);
const summary = computed(() => simulationSummary(result.value));
const diff = computed(() => (baseline.value && result.value ? diffAccess(baseline.value, result.value) : null));
const teamName = computed(() => teams.value.find((t) => t.id === Number(teamId.value))?.name || '');

const run = async () => {
  const res = await api('/api/admin/access/simulate', {
    method: 'POST',
    body: buildSimulateBody({ text: text.value, restricted: restricted.value, teamId: teamId.value }),
  });
  if (!res.ok) {
    error.value = res.error;
    return null;
  }
  return normalise(res.data);
};

// The API sends empty lists as [], but a missing field must not break the page.
const normalise = (data) => ({
  ...data,
  patterns: data.patterns || [],
  errors: data.errors || [],
  warnings: data.warnings || [],
  matched: data.matched || [],
  unmatched: data.unmatched || [],
  hidden: data.hidden || [],
  unavailable_nodes: data.unavailable_nodes || [],
});

const simulate = async () => {
  if (textProblem.value || loading.value) return;
  loading.value = true;
  error.value = '';
  const outcome = await run();
  loading.value = false;
  if (outcome) result.value = outcome;
};

// Loading an account fills the form and simulates its current setting, which
// later runs are compared with.
const startFromUser = async () => {
  const seq = ++startSeq;
  baseline.value = null;
  const user = users.value.find((u) => u.id === Number(fromUserId.value));
  if (!user) {
    loading.value = false;
    return;
  }
  text.value = user.allowed_containers || '';
  restricted.value = !!user.is_restricted_access;
  teamId.value = user.team_id || '';
  loading.value = true;
  error.value = '';
  const outcome = await run();
  if (seq !== startSeq) return;
  loading.value = false;
  if (outcome) {
    baseline.value = outcome;
    result.value = outcome;
  }
};

const reset = () => {
  startSeq++;
  loading.value = false;
  text.value = '';
  restricted.value = true;
  teamId.value = '';
  fromUserId.value = '';
  result.value = null;
  baseline.value = null;
  error.value = '';
};

onMounted(async () => {
  const [userList, teamList] = await Promise.all([api('/api/admin/access/users?limit=100'), api('/api/admin/teams')]);
  if (userList.ok) users.value = userList.data?.users || [];
  if (teamList.ok) teams.value = teamList.data || [];
});
</script>

<style scoped>
.acc-sim {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}
.acc-sim h3 {
  margin: 1rem 0 0.4rem;
}
.acc-sim h4 {
  margin: 0 0 0.35rem;
  font-size: 0.8rem;
  font-weight: 700;
  color: var(--text-dim);
}
.acc-findings {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 0.45rem;
}
.acc-findings li {
  display: flex;
  gap: 0.6rem;
  align-items: flex-start;
  font-size: 0.83rem;
  color: var(--text-main);
}
.acc-findings .badge {
  flex: none;
}
.acc-columns {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 1rem;
}
.acc-names {
  list-style: none;
  margin: 0;
  padding: 0;
  max-height: 18rem;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  font-size: 0.83rem;
  overflow-wrap: anywhere;
}
</style>
