<template>
  <div class="idn-page animate-fade-in">
    <div class="idn-header glass">
      <div>
        <h1>Identity &amp; access</h1>
        <p>Sign-in policy, single sign-on, and the security state of every account.</p>
      </div>
      <button type="button" class="idn-btn" :disabled="loading" @click="loadAll">Refresh</button>
    </div>

    <div v-if="loading && !form" class="idn-loading">Loading…</div>
    <p v-else-if="loadError" class="idn-banner error" role="alert">{{ loadError }}</p>

    <template v-if="form">
      <form class="idn-card" aria-labelledby="idn-policy-title" @submit.prevent="save">
        <div class="idn-card-head"><h2 id="idn-policy-title">Sign-in policy</h2></div>
        <label class="idn-check">
          <input v-model="form.requireMfaForAdmins" type="checkbox" />
          <span>Require two-factor authentication for administrators<small>Administrators without it can only reach their account page until they enrol. Single sign-on sessions and access tokens are exempt.</small></span>
        </label>
        <label class="idn-check">
          <input v-model="form.localLoginDisabled" type="checkbox" :disabled="!form.oidc.enabled" />
          <span>Turn password sign-in off (single sign-on only)<small>Available once single sign-on is enabled below. If the provider breaks, start LightHouse with <code>LIGHTHOUSE_FORCE_LOCAL_LOGIN=true</code> to bring password sign-in back.</small></span>
        </label>
        <p v-if="forcedByEnv" class="idn-banner warn" role="status">Password sign-in is currently forced on by <code>LIGHTHOUSE_FORCE_LOCAL_LOGIN</code>.</p>

        <div class="idn-card-head" style="margin-top: 0.5rem;"><h2 id="idn-sso-title">Single sign-on (OpenID Connect)</h2></div>
        <p class="idn-muted">
          Works with Authentik, Keycloak, Entra ID, Okta and any other OpenID Connect provider. Register this redirect URI with the provider:
          <span class="idn-mono">{{ redirectUrl }}</span>
          <button type="button" class="idn-btn small" style="margin-left: 0.5rem;" @click="copy(redirectUrl)">Copy</button>
        </p>

        <label class="idn-check">
          <input v-model="form.oidc.enabled" type="checkbox" />
          <span>Enable single sign-on</span>
        </label>

        <div class="idn-grid">
          <div class="idn-field">
            <label for="idn-oidc-name">Button label</label>
            <input id="idn-oidc-name" v-model="form.oidc.name" class="idn-input" maxlength="40" placeholder="Single sign-on" />
          </div>
          <div class="idn-field">
            <label for="idn-oidc-issuer">Issuer URL</label>
            <input id="idn-oidc-issuer" v-model="form.oidc.issuer" class="idn-input" placeholder="https://idp.example.com/realms/main" autocomplete="off" />
          </div>
          <div class="idn-field">
            <label for="idn-oidc-client">Client ID</label>
            <input id="idn-oidc-client" v-model="form.oidc.clientId" class="idn-input" autocomplete="off" />
          </div>
          <div class="idn-field">
            <label for="idn-oidc-secret">Client secret</label>
            <input
              id="idn-oidc-secret"
              v-model="form.oidc.clientSecret"
              class="idn-input"
              type="password"
              autocomplete="new-password"
              :placeholder="form.oidc.hasClientSecret ? '•••••••• (stored; type to replace)' : 'Optional for public clients'"
              :disabled="form.oidc.clearClientSecret"
            />
            <label v-if="form.oidc.hasClientSecret" class="idn-check"><input v-model="form.oidc.clearClientSecret" type="checkbox" /> Remove the stored secret</label>
          </div>
          <div class="idn-field">
            <label for="idn-oidc-scopes">Scopes</label>
            <input id="idn-oidc-scopes" v-model="form.oidc.scopes" class="idn-input" placeholder="openid email profile" />
          </div>
          <div class="idn-field">
            <label for="idn-oidc-groups">Groups claim</label>
            <input id="idn-oidc-groups" v-model="form.oidc.groupsClaim" class="idn-input" placeholder="groups" />
            <span class="idn-hint">Use a dotted path for nested claims, e.g. <code>realm_access.roles</code>.</span>
          </div>
          <div class="idn-field">
            <label for="idn-oidc-domains">Allowed email domains</label>
            <textarea id="idn-oidc-domains" v-model="form.oidc.allowedEmailDomains" class="idn-textarea" rows="3" placeholder="example.com"></textarea>
            <span class="idn-hint">One per line. Empty allows any domain. Checked on every sign-in.</span>
          </div>
          <div class="idn-field">
            <label for="idn-public-url">Public URL (optional)</label>
            <input id="idn-public-url" v-model="form.publicUrl" class="idn-input" placeholder="https://lighthouse.example.com" />
            <span class="idn-hint">Only needed behind a proxy that does not forward the original host.</span>
          </div>
        </div>

        <label class="idn-check">
          <input v-model="form.oidc.autoProvision" type="checkbox" />
          <span>Create accounts for new users automatically<small>Without this only people whose verified email matches an existing account can sign in. New accounts are never administrators and see no containers until a team or role gives them access.</small></span>
        </label>
        <div class="idn-field" style="max-width: 22rem;">
          <label for="idn-oidc-role">Default role template for new accounts</label>
          <select id="idn-oidc-role" v-model="form.oidc.defaultRoleTemplate" class="idn-select">
            <option value="">None (no permissions)</option>
            <option v-for="r in roleTemplates" :key="r.id" :value="String(r.id)">{{ r.name }}</option>
          </select>
        </div>

        <div class="idn-field">
          <span class="idn-label">Group → team mapping</span>
          <div class="idn-rows">
            <div v-for="(row, i) in form.oidc.groupTeamMap" :key="i" class="idn-row">
              <input v-model="row.group" class="idn-input" :aria-label="`Provider group ${i + 1}`" placeholder="Provider group name" />
              <select v-model="row.teamId" class="idn-select" :aria-label="`Team for group ${i + 1}`">
                <option value="" disabled>Choose a team</option>
                <option v-for="t in teams" :key="t.id" :value="String(t.id)">{{ t.name }}</option>
              </select>
              <button type="button" class="idn-btn small danger" :aria-label="`Remove mapping ${i + 1}`" @click="form.oidc.groupTeamMap.splice(i, 1)">Remove</button>
            </div>
          </div>
          <div class="idn-actions"><button type="button" class="idn-btn small" :disabled="!teams.length" @click="form.oidc.groupTeamMap.push({ group: '', teamId: '' })">Add mapping</button></div>
          <span class="idn-hint">Re-applied on every sign-in; the first matching group wins. Leaving every mapped group removes the team.</span>
        </div>

        <p v-if="confirmLockout" class="idn-banner warn" role="alert">
          Password sign-in will be turned off: everyone, including you, must then sign in through single sign-on. Check the connection first with “Test saved connection”. Save again to confirm.
        </p>
        <p v-if="saveError" class="idn-banner error" role="alert">{{ saveError }}</p>
        <p v-if="testResult" class="idn-banner" :class="testResult.ok ? 'ok' : 'error'" role="status">
          <template v-if="testResult.ok">Connection works: {{ testResult.signing_keys }} signing key(s), token endpoint {{ testResult.token_endpoint }}.</template>
          <template v-else>Connection test failed: {{ testResult.error }}</template>
        </p>
        <div class="idn-actions">
          <button class="idn-btn primary" type="submit" :disabled="saving">{{ saving ? 'Saving…' : confirmLockout ? 'Confirm and save' : 'Save settings' }}</button>
          <button class="idn-btn" type="button" :disabled="testing || !savedIssuer" @click="testConnection">{{ testing ? 'Testing…' : 'Test saved connection' }}</button>
        </div>
      </form>

      <section class="idn-card" aria-labelledby="idn-users-title">
        <div class="idn-card-head">
          <div>
            <h2 id="idn-users-title">Accounts</h2>
            <p class="idn-muted">Two-factor status and active sessions. Reset a lost authenticator, sign someone out everywhere, or clear a lockout.</p>
          </div>
        </div>
        <div v-if="usersLoading && !users.length" class="idn-loading">Loading accounts…</div>
        <p v-else-if="usersError" class="idn-banner error" role="alert">{{ usersError }}</p>
        <div v-else-if="!users.length" class="idn-empty">No accounts.</div>
        <div v-else class="idn-table-wrap">
          <table class="idn-table">
            <thead>
              <tr><th scope="col">Account</th><th scope="col">2FA</th><th scope="col">Sign-in</th><th scope="col">Sessions</th><th scope="col"><span class="sr-only">Actions</span></th></tr>
            </thead>
            <tbody>
              <tr v-for="u in users" :key="u.id">
                <td>
                  <strong>{{ u.username }}</strong>
                  <div class="idn-badges" style="margin-top: 0.25rem;">
                    <span v-if="u.is_admin" class="badge badge-dim">Admin</span>
                    <span v-if="!u.is_active" class="badge badge-error">Deactivated</span>
                    <span v-if="u.identity.locked_until" class="badge badge-warning" :title="`Locked until ${new Date(u.identity.locked_until).toLocaleTimeString()}`">Locked</span>
                  </div>
                </td>
                <td><span class="badge" :class="u.identity.mfa_enabled ? 'badge-success' : 'badge-dim'">{{ u.identity.mfa_enabled ? 'On' : 'Off' }}</span></td>
                <td>{{ signInLabel(u.identity) }}</td>
                <td>{{ u.identity.active_sessions }}</td>
                <td class="actions">
                  <div class="idn-actions" style="justify-content: flex-end;">
                    <template v-if="pending && pending.id === u.id">
                      <label v-if="pending.action === 'sessions'" class="idn-check" style="margin-right: 0.5rem;"><input v-model="pending.includeTokens" type="checkbox" /> also revoke access tokens</label>
                      <button type="button" class="idn-btn small danger" :disabled="actionBusy" @click="runPending">Confirm</button>
                      <button type="button" class="idn-btn small" @click="pending = null">Cancel</button>
                    </template>
                    <template v-else>
                      <button type="button" class="idn-btn small" :disabled="!u.identity.mfa_enabled || actionBusy" @click="ask(u, 'mfa')">Reset 2FA</button>
                      <button type="button" class="idn-btn small" :disabled="!u.identity.active_sessions || actionBusy" @click="ask(u, 'sessions')">Sign out everywhere</button>
                      <button v-if="u.identity.locked_until" type="button" class="idn-btn small" :disabled="actionBusy" @click="unlock(u)">Unlock</button>
                    </template>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="pages > 1" class="idn-actions">
          <button type="button" class="idn-btn small" :disabled="page <= 1 || usersLoading" @click="loadUsers(page - 1)">Previous</button>
          <span class="idn-muted">Page {{ page }} of {{ pages }}</span>
          <button type="button" class="idn-btn small" :disabled="page >= pages || usersLoading" @click="loadUsers(page + 1)">Next</button>
        </div>
      </section>
    </template>
  </div>
</template>

<script setup>
import { ref, watch, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { settingsToForm, formToSettings, mergeUserStatus } from './helpers.js';

const loading = ref(false);
const loadError = ref('');
const form = ref(null);
const redirectUrl = ref('');
const forcedByEnv = ref(false);
const savedIssuer = ref('');
const savedLocalLoginDisabled = ref(false);
const confirmLockout = ref(false);
const teams = ref([]);
const roleTemplates = ref([]);
const saving = ref(false);
const saveError = ref('');
const testing = ref(false);
const testResult = ref(null);

const users = ref([]);
const usersLoading = ref(false);
const usersError = ref('');
const page = ref(1);
const pages = ref(1);
const pending = ref(null);
const actionBusy = ref(false);
let usersSeq = 0;

const copy = async (text) => {
  try {
    await navigator.clipboard.writeText(text);
    showToast('Copied', 'Copied to the clipboard.', 'success');
  } catch {
    showToast('Copy failed', 'Select the text and copy it manually.', 'error');
  }
};

const signInLabel = (identity) => {
  if (identity.sso_linked && identity.has_password) return 'Password + SSO';
  if (identity.sso_linked) return 'SSO';
  return identity.has_password ? 'Password' : 'None';
};

const loadSettings = async () => {
  const [settings, teamList, roles] = await Promise.all([
    api('/api/admin/identity/settings'),
    api('/api/admin/teams'),
    api('/api/admin/role_templates'),
  ]);
  if (!settings.ok) {
    loadError.value = settings.error;
    return;
  }
  form.value = settingsToForm(settings.data);
  redirectUrl.value = settings.data.oidc.redirect_url;
  forcedByEnv.value = !!settings.data.local_login_forced_by_env;
  savedIssuer.value = settings.data.oidc.issuer;
  savedLocalLoginDisabled.value = !!settings.data.local_login_disabled;
  confirmLockout.value = false;
  teams.value = teamList.ok ? teamList.data || [] : [];
  roleTemplates.value = roles.ok ? roles.data || [] : [];
};

// loadUsers shows one page of accounts and joins the identity status of those ids.
const loadUsers = async (target = 1) => {
  const seq = ++usersSeq;
  pending.value = null;
  usersLoading.value = true;
  usersError.value = '';
  const list = await api(`/api/admin/users?page=${encodeURIComponent(target)}`);
  if (seq !== usersSeq) return;
  if (!list.ok) {
    usersLoading.value = false;
    usersError.value = list.error;
    return;
  }
  const rows = list.data?.users || [];
  const ids = rows.map((u) => u.id).join(',');
  const status = ids ? await api(`/api/admin/identity/users?ids=${ids}`) : { ok: true, data: [] };
  if (seq !== usersSeq) return;
  usersLoading.value = false;
  if (!status.ok) {
    usersError.value = status.error;
    return;
  }
  users.value = mergeUserStatus(rows, status.data);
  page.value = list.data?.page || target;
  pages.value = list.data?.pages || 1;
};

const loadAll = async () => {
  loading.value = true;
  loadError.value = '';
  await loadSettings();
  loading.value = false;
  if (form.value) await loadUsers(page.value);
};

const save = async () => {
  if (saving.value) return;
  saveError.value = '';
  testResult.value = null;
  if (form.value.localLoginDisabled && !savedLocalLoginDisabled.value && !confirmLockout.value) {
    confirmLockout.value = true;
    return;
  }
  confirmLockout.value = false;
  saving.value = true;
  const res = await api('/api/admin/identity/settings', { method: 'PUT', body: formToSettings(form.value) });
  saving.value = false;
  if (!res.ok) {
    saveError.value = res.error;
    return;
  }
  showToast('Saved', 'Identity settings were saved.', 'success');
  await loadSettings();
};

const testConnection = async () => {
  if (testing.value) return;
  testing.value = true;
  testResult.value = null;
  const res = await api('/api/admin/identity/oidc/test', { method: 'POST' });
  testing.value = false;
  testResult.value = res.ok ? res.data : { ok: false, error: res.error };
};

const ask = (user, action) => {
  pending.value = { id: user.id, action, includeTokens: false };
};

const runPending = async () => {
  if (actionBusy.value || !pending.value) return;
  const { id, action, includeTokens } = pending.value;
  actionBusy.value = true;
  const res = action === 'mfa'
    ? await api(`/api/admin/users/${encodeURIComponent(id)}/mfa/reset`, { method: 'POST' })
    : await api(`/api/admin/users/${encodeURIComponent(id)}/sessions${includeTokens ? '?include_tokens=true' : ''}`, { method: 'DELETE' });
  actionBusy.value = false;
  pending.value = null;
  if (res.ok) {
    showToast('Done', action === 'mfa' ? 'Two-factor authentication was reset.' : 'The user was signed out everywhere.', 'success');
    await loadUsers(page.value);
  } else {
    showToast('Action failed', res.error, 'error');
  }
};

const unlock = async (user) => {
  if (actionBusy.value) return;
  actionBusy.value = true;
  const res = await api(`/api/admin/users/${encodeURIComponent(user.id)}/unlock`, { method: 'POST' });
  actionBusy.value = false;
  if (res.ok) {
    showToast('Unlocked', `${user.username} can sign in again.`, 'success');
    await loadUsers(page.value);
  } else {
    showToast('Action failed', res.error, 'error');
  }
};

watch(
  () => form.value?.oidc?.enabled,
  (enabled) => {
    if (form.value && enabled === false) form.value.localLoginDisabled = false;
  },
);

onMounted(loadAll);
</script>

<style src="./identity.css"></style>
<style scoped>
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; }
</style>
