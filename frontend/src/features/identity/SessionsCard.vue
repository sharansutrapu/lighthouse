<template>
  <section class="idn-card" aria-labelledby="idn-sessions-title">
    <div class="idn-card-head">
      <div>
        <h2 id="idn-sessions-title">Active sessions</h2>
        <p class="idn-muted">Where you are signed in right now. Revoke anything you do not recognise.</p>
      </div>
      <div class="idn-actions">
        <button type="button" class="idn-btn small" :disabled="loading" @click="load">Refresh</button>
        <button type="button" class="idn-btn small danger" :disabled="busy || others === 0" @click="revokeOthers">Sign out everywhere else</button>
      </div>
    </div>

    <div v-if="loading && !sessions.length" class="idn-loading">Loading sessions…</div>
    <p v-else-if="error" class="idn-banner error" role="alert">{{ error }}</p>
    <div v-else-if="!sessions.length" class="idn-empty">No active sessions.</div>

    <div v-else class="idn-table-wrap">
      <table class="idn-table">
        <thead>
          <tr><th scope="col">Device</th><th scope="col">Address</th><th scope="col">Signed in</th><th scope="col">Last active</th><th scope="col">Method</th><th scope="col"><span class="sr-only">Actions</span></th></tr>
        </thead>
        <tbody>
          <tr v-for="s in sessions" :key="s.id">
            <td>
              {{ describeUserAgent(s.user_agent) }}
              <span v-if="s.current" class="badge badge-success" style="margin-left: 0.4rem;">This session</span>
            </td>
            <td class="idn-mono">{{ s.ip || '—' }}</td>
            <td :title="new Date(s.created_at).toLocaleString()">{{ timeAgo(s.created_at) }}</td>
            <td :title="new Date(s.last_used_at).toLocaleString()">{{ timeAgo(s.last_used_at) }}</td>
            <td>{{ authMethodLabel(s.auth_method) }}</td>
            <td class="actions">
              <button type="button" class="idn-btn small danger" :disabled="busy" :aria-label="`Revoke session on ${describeUserAgent(s.user_agent)}`" @click="revoke(s)">
                {{ s.current ? 'Sign out' : 'Revoke' }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue';
import { useRouter } from 'vue-router';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { secureStorage } from '../../utils/storage.js';
import { sharedState, showToast } from '../../utils/sharedState';
import { describeUserAgent, authMethodLabel } from './helpers.js';

const router = useRouter();
const sessions = ref([]);
const loading = ref(false);
const busy = ref(false);
const error = ref('');

const others = computed(() => sessions.value.filter((s) => !s.current).length);

const load = async () => {
  loading.value = true;
  error.value = '';
  const res = await api('/api/user/sessions');
  loading.value = false;
  if (res.ok) sessions.value = res.data || [];
  else error.value = res.status === 403 ? 'Finish setting up two-factor authentication to manage sessions.' : res.error;
};

// revoke ends one session. Ending the current one signs this browser out.
const revoke = async (session) => {
  busy.value = true;
  const res = await api(`/api/user/sessions/${encodeURIComponent(session.id)}`, { method: 'DELETE' });
  busy.value = false;
  if (!res.ok) {
    showToast('Could not revoke the session', res.error, 'error');
    return;
  }
  if (session.current) {
    secureStorage.removeItem('token');
    secureStorage.removeItem('refresh_token');
    secureStorage.removeItem('user');
    sharedState.currentUser = null;
    router.replace('/login');
    return;
  }
  showToast('Session revoked', 'That device has been signed out.', 'success');
  await load();
};

const revokeOthers = async () => {
  busy.value = true;
  const res = await api('/api/user/sessions', { method: 'DELETE' });
  busy.value = false;
  if (res.ok) {
    showToast('Signed out', `${res.data?.revoked ?? 0} other session(s) ended.`, 'success');
    await load();
  } else {
    showToast('Could not sign out other sessions', res.error, 'error');
  }
};

onMounted(load);
</script>

<style src="./identity.css"></style>
<style scoped>
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; }
</style>
