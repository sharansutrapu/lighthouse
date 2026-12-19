<template>
  <section class="idn-card" aria-labelledby="idn-tokens-title">
    <div class="idn-card-head">
      <div>
        <h2 id="idn-tokens-title">Personal access tokens</h2>
        <p class="idn-muted">
          For scripts and AI agents (MCP). A token acts with your permissions but never more than the scopes you give it, expires, and can be limited to certain networks.
        </p>
      </div>
      <button type="button" class="idn-btn small" :disabled="loading" @click="load">Refresh</button>
    </div>

    <!-- A token that was just created: shown once. -->
    <div v-if="created" class="idn-form">
      <p class="idn-banner ok" role="status"><strong>Token “{{ created.name }}” created.</strong> Copy it now: it will not be shown again.</p>
      <div class="idn-secret">
        <code aria-label="New token">{{ created.token }}</code>
        <button type="button" class="idn-btn small" @click="copy(created.token)">Copy token</button>
      </div>
      <h3>MCP client configuration</h3>
      <p class="idn-muted">Add this to your Claude Desktop or Cursor configuration:</p>
      <pre class="idn-pre">{{ mcpConfig }}</pre>
      <div class="idn-actions">
        <button type="button" class="idn-btn small" @click="copy(mcpConfig)">Copy configuration</button>
        <button type="button" class="idn-btn primary small" @click="created = null">Done</button>
      </div>
    </div>

    <form v-else class="idn-form" @submit.prevent="create">
      <h3>Create a token</h3>
      <div class="idn-grid">
        <div class="idn-field">
          <label for="idn-token-name">Name</label>
          <input id="idn-token-name" v-model="name" class="idn-input" maxlength="64" placeholder="e.g. Cursor IDE, nightly backup job" required />
        </div>
        <div class="idn-field">
          <label for="idn-token-expiry">Expires after</label>
          <select id="idn-token-expiry" v-model.number="days" class="idn-select">
            <option v-for="o in PAT_EXPIRY_OPTIONS" :key="o.days" :value="o.days">{{ o.label }}</option>
          </select>
        </div>
      </div>

      <fieldset class="idn-field" style="border: none; padding: 0; margin: 0;">
        <legend class="idn-label" style="margin-bottom: 0.4rem;">Scopes</legend>
        <div class="idn-scope-list">
          <label v-for="s in PAT_SCOPES" :key="s.id" class="idn-check" :class="{ locked: s.locked }">
            <input v-model="selected[s.id]" type="checkbox" :disabled="s.locked" />
            <span>{{ s.label }}<small>{{ s.help }}</small></span>
          </label>
        </div>
      </fieldset>

      <div class="idn-field">
        <label for="idn-token-networks">Allowed networks (optional)</label>
        <textarea id="idn-token-networks" v-model="networks" class="idn-textarea" placeholder="10.0.0.0/8&#10;203.0.113.7" rows="3"></textarea>
        <span class="idn-hint">One IP address or CIDR range per line. Leave empty to allow any address.</span>
      </div>

      <div v-if="mfaEnabled" class="idn-field" style="max-width: 18rem;">
        <label for="idn-token-password">Your password</label>
        <input id="idn-token-password" v-model="password" class="idn-input" type="password" autocomplete="current-password" required />
        <span class="idn-hint">Needed because two-factor authentication is on.</span>
      </div>

      <p v-if="formError" class="idn-banner error" role="alert">{{ formError }}</p>
      <div class="idn-actions">
        <button class="idn-btn primary" type="submit" :disabled="busy || !name.trim()">{{ busy ? 'Creating…' : 'Create token' }}</button>
      </div>
    </form>

    <h3>Your tokens</h3>
    <div v-if="loading && !tokens.length" class="idn-loading">Loading tokens…</div>
    <p v-else-if="error" class="idn-banner error" role="alert">{{ error }}</p>
    <div v-else-if="!tokens.length" class="idn-empty">You have no personal access tokens.</div>
    <div v-else class="idn-table-wrap">
      <table class="idn-table">
        <thead>
          <tr><th scope="col">Token</th><th scope="col">Scopes</th><th scope="col">Expires</th><th scope="col">Networks</th><th scope="col">Last used</th><th scope="col"><span class="sr-only">Actions</span></th></tr>
        </thead>
        <tbody>
          <tr v-for="t in tokens" :key="t.id">
            <td>
              <strong>{{ t.name }}</strong>
              <div class="idn-mono idn-hint">{{ t.prefix ? `${t.prefix}…` : '' }}</div>
              <span v-if="t.legacy" class="badge badge-warning" title="Created before scopes and expiry existed. Replace it with a scoped token.">Legacy</span>
            </td>
            <td><div class="idn-badges"><span v-for="s in (t.scopes || [])" :key="s" class="badge badge-dim">{{ s }}</span></div></td>
            <td>
              <span class="badge" :class="`badge-${expiryState(t).level}`">{{ expiryState(t).label }}</span>
              <div v-if="t.expires_at" class="idn-hint">{{ new Date(t.expires_at).toLocaleDateString() }}</div>
            </td>
            <td class="idn-mono">{{ (t.allowed_cidrs || []).length ? t.allowed_cidrs.join(', ') : 'Any' }}</td>
            <td>
              <span v-if="t.last_used_at" :title="new Date(t.last_used_at).toLocaleString()">{{ timeAgo(t.last_used_at) }}</span>
              <span v-else class="idn-hint">Never</span>
              <div v-if="t.last_used_ip" class="idn-mono idn-hint">{{ t.last_used_ip }}</div>
            </td>
            <td class="actions">
              <button v-if="confirming !== t.id" type="button" class="idn-btn small danger" :aria-label="`Revoke token ${t.name}`" @click="confirming = t.id">Revoke</button>
              <template v-else>
                <button type="button" class="idn-btn small danger" :disabled="busy" @click="revoke(t)">Confirm revoke</button>
                <button type="button" class="idn-btn small" @click="confirming = null">Cancel</button>
              </template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { showToast } from '../../utils/sharedState';
import { PAT_SCOPES, PAT_EXPIRY_OPTIONS, scopesFromSelection, parseNetworks, expiryState, buildMcpConfig } from './helpers.js';

defineProps({ mfaEnabled: { type: Boolean, default: false } });

const tokens = ref([]);
const loading = ref(false);
const error = ref('');
const busy = ref(false);
const confirming = ref(null);
const created = ref(null);
let loadSeq = 0;

const name = ref('');
const days = ref(90);
const networks = ref('');
const password = ref('');
const formError = ref('');
const selected = reactive({ read: true, write: false, exec: false });

const mcpConfig = computed(() => (created.value ? buildMcpConfig(window.location.origin, created.value.token) : ''));

const copy = async (text) => {
  try {
    await navigator.clipboard.writeText(text);
    showToast('Copied', 'Copied to the clipboard.', 'success');
  } catch {
    showToast('Copy failed', 'Select the text and copy it manually.', 'error');
  }
};

const load = async () => {
  const seq = ++loadSeq;
  loading.value = true;
  error.value = '';
  const res = await api('/api/tokens');
  if (seq !== loadSeq) return;
  loading.value = false;
  if (res.ok) tokens.value = res.data || [];
  else error.value = res.status === 403 ? 'Finish setting up two-factor authentication to manage tokens.' : res.error;
};

const create = async () => {
  if (busy.value) return;
  formError.value = '';
  const trimmedName = name.value.trim();
  if (!trimmedName) {
    formError.value = 'Token name is required.';
    return;
  }
  const { entries, errors } = parseNetworks(networks.value);
  if (errors.length) {
    formError.value = errors[0];
    return;
  }
  const body = { name: trimmedName, scopes: scopesFromSelection(selected), expires_in_days: days.value, allowed_cidrs: entries };
  if (password.value) body.password = password.value;
  busy.value = true;
  const res = await api('/api/tokens', { method: 'POST', body });
  busy.value = false;
  if (!res.ok) {
    formError.value = res.error;
    return;
  }
  created.value = res.data;
  name.value = '';
  days.value = 90;
  networks.value = '';
  password.value = '';
  selected.write = false;
  selected.exec = false;
  await load();
};

const revoke = async (token) => {
  if (busy.value) return;
  busy.value = true;
  const res = await api(`/api/tokens/${encodeURIComponent(token.id)}`, { method: 'DELETE' });
  busy.value = false;
  confirming.value = null;
  if (res.ok) {
    showToast('Token revoked', 'Anything using it has lost access.', 'success');
    await load();
  } else {
    showToast('Could not revoke the token', res.error, 'error');
  }
};

onMounted(load);
</script>

<style src="./identity.css"></style>
<style scoped>
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; }
</style>
