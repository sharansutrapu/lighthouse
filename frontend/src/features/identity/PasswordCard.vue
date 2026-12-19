<template>
  <section class="idn-card" aria-labelledby="idn-password-title">
    <div class="idn-card-head">
      <h2 id="idn-password-title">Password</h2>
    </div>

    <p v-if="!supported" class="idn-muted">
      This account signs in through single sign-on, so its password is managed by your identity provider.
    </p>

    <form v-else class="idn-form" @submit.prevent="submit">
      <div class="idn-grid">
        <div class="idn-field">
          <label for="idn-current-password">Current password</label>
          <input id="idn-current-password" v-model="current" class="idn-input" type="password" autocomplete="current-password" required />
        </div>
        <div class="idn-field">
          <label for="idn-new-password">New password</label>
          <input id="idn-new-password" v-model="next" class="idn-input" type="password" autocomplete="new-password" minlength="8" maxlength="72" required />
        </div>
        <div class="idn-field">
          <label for="idn-confirm-password">Confirm new password</label>
          <input id="idn-confirm-password" v-model="confirm" class="idn-input" type="password" autocomplete="new-password" minlength="8" maxlength="72" required />
        </div>
      </div>
      <p v-if="error" class="idn-banner error" role="alert">{{ error }}</p>
      <div class="idn-actions">
        <button class="idn-btn primary" type="submit" :disabled="busy">{{ busy ? 'Changing…' : 'Change password' }}</button>
        <span class="idn-hint">At least 8 characters. Changing your password signs you out everywhere.</span>
      </div>
    </form>
  </section>
</template>

<script setup>
import { ref } from 'vue';
import { useRouter } from 'vue-router';
import { apiFetch, getAPIError } from '../../utils/apiFetch.js';
import { secureStorage } from '../../utils/storage.js';
import { sharedState, showToast } from '../../utils/sharedState';

defineProps({ supported: { type: Boolean, default: true } });

const router = useRouter();
const current = ref('');
const next = ref('');
const confirm = ref('');
const error = ref('');
const busy = ref(false);

// submit changes the password. The server ends every session on success, so the
// stored tokens are dropped and the user signs in again with the new password.
const submit = async () => {
  if (busy.value) return;
  error.value = '';
  if (next.value.length < 8) {
    error.value = 'The new password must be at least 8 characters.';
    return;
  }
  if (new TextEncoder().encode(next.value).length > 72) {
    error.value = 'The new password must be at most 72 bytes long.';
    return;
  }
  if (next.value !== confirm.value) {
    error.value = 'The new passwords do not match.';
    return;
  }
  busy.value = true;
  try {
    const res = await apiFetch('/api/user/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ password: next.value, current_password: current.value }).toString(),
    });
    if (!res.ok) {
      error.value = await getAPIError(res, 'The password could not be changed.');
      return;
    }
    current.value = '';
    next.value = '';
    confirm.value = '';
    secureStorage.removeItem('token');
    secureStorage.removeItem('refresh_token');
    secureStorage.removeItem('user');
    sharedState.currentUser = null;
    showToast('Password updated', 'Sign in again with your new password.', 'success');
    router.replace('/login');
  } catch {
    error.value = 'The server could not be reached.';
  } finally {
    busy.value = false;
  }
};
</script>

<style src="./identity.css"></style>
