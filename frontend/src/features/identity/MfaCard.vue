<template>
  <section class="idn-card" aria-labelledby="idn-mfa-title">
    <div class="idn-card-head">
      <div>
        <h2 id="idn-mfa-title">Two-factor authentication</h2>
        <p class="idn-muted">Adds a six-digit code from an authenticator app to your password.</p>
      </div>
      <span v-if="status" class="badge" :class="status.enabled ? 'badge-success' : 'badge-dim'">{{ status.enabled ? 'On' : 'Off' }}</span>
    </div>

    <!-- Recovery codes are shown once, right after enabling. -->
    <div v-if="recoveryCodes.length" class="idn-form">
      <p class="idn-banner ok" role="status"><strong>Two-factor authentication is on.</strong> Save these recovery codes now: each one works once if you lose your authenticator, and they will not be shown again.</p>
      <div class="idn-codes" aria-label="Recovery codes"><span v-for="code in recoveryCodes" :key="code">{{ code }}</span></div>
      <div class="idn-actions">
        <button type="button" class="idn-btn" @click="copy(recoveryCodes.join('\n'))">Copy codes</button>
        <button type="button" class="idn-btn" @click="download">Download .txt</button>
      </div>
      <label class="idn-check"><input v-model="saved" type="checkbox" /> I have saved my recovery codes somewhere safe</label>
      <div class="idn-actions"><button type="button" class="idn-btn primary" :disabled="!saved" @click="finish">Done</button></div>
    </div>

    <div v-else-if="loading" class="idn-loading">Loading…</div>
    <p v-else-if="error" class="idn-banner error" role="alert">{{ error }}</p>

    <template v-else-if="status">
      <p v-if="status.enrolment_required" class="idn-banner warn" role="status">
        Your administrator requires two-factor authentication for administrators. Set it up below to continue using LightHouse.
      </p>

      <p v-if="!status.supported" class="idn-muted">
        This account signs in through single sign-on, so two-factor authentication is handled by your identity provider.
      </p>

      <!-- Enrolment in progress -->
      <div v-else-if="setup" class="idn-form">
        <ol class="idn-steps">
          <li>Install an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password, Aegis, …).</li>
          <li>Add an account and choose <strong>enter a setup key</strong>. Use this key, name the account “LightHouse”, and keep the type <strong>time-based</strong>.</li>
          <li>Type the six-digit code the app shows to confirm.</li>
        </ol>
        <div class="idn-secret">
          <code aria-label="Setup key">{{ groupSecret(setup.secret) }}</code>
          <button type="button" class="idn-btn small" @click="copy(setup.secret)">Copy key</button>
        </div>
        <p class="idn-muted"><template v-if="setupLink">On a phone you can <a :href="setupLink">open this setup link in your authenticator app</a>. </template>Account: <span class="idn-mono">{{ setup.account }}</span></p>
        <form class="idn-form" @submit.prevent="confirmSetup">
          <div class="idn-field" style="max-width: 16rem;">
            <label for="idn-mfa-code">Verification code</label>
            <input id="idn-mfa-code" v-model="code" class="idn-input" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456" required />
          </div>
          <p v-if="formError" class="idn-banner error" role="alert">{{ formError }}</p>
          <div class="idn-actions">
            <button class="idn-btn primary" type="submit" :disabled="busy || !code.trim()">{{ busy ? 'Checking…' : 'Turn on' }}</button>
            <button class="idn-btn" type="button" @click="cancelSetup">Cancel</button>
          </div>
        </form>
      </div>

      <!-- Enabled -->
      <div v-else-if="status.enabled" class="idn-form">
        <p class="idn-muted">
          Enabled <span v-if="status.enabled_at">on {{ new Date(status.enabled_at).toLocaleDateString() }}</span>.
          <strong :class="{ 'idn-low': status.recovery_codes_remaining <= 2 }">{{ status.recovery_codes_remaining }}</strong> of 10 recovery codes left.
          <span v-if="status.recovery_codes_remaining <= 2">Turn two-factor authentication off and on again to get a fresh set.</span>
        </p>
        <form v-if="disabling" class="idn-form" @submit.prevent="disable">
          <div class="idn-grid">
            <div class="idn-field">
              <label for="idn-mfa-disable-password">Password</label>
              <input id="idn-mfa-disable-password" v-model="password" class="idn-input" type="password" autocomplete="current-password" required />
            </div>
            <div class="idn-field">
              <label for="idn-mfa-disable-code">Authenticator or recovery code</label>
              <input id="idn-mfa-disable-code" v-model="code" class="idn-input" autocomplete="one-time-code" maxlength="32" required />
            </div>
          </div>
          <p v-if="formError" class="idn-banner error" role="alert">{{ formError }}</p>
          <div class="idn-actions">
            <button class="idn-btn danger" type="submit" :disabled="busy">{{ busy ? 'Working…' : 'Turn off' }}</button>
            <button class="idn-btn" type="button" @click="cancelDisable">Cancel</button>
          </div>
        </form>
        <div v-else class="idn-actions">
          <button class="idn-btn danger" type="button" :disabled="status.required" @click="disabling = true">Turn off…</button>
          <span v-if="status.required" class="idn-hint">Required for administrators.</span>
        </div>
      </div>

      <!-- Not enabled -->
      <div v-else class="idn-form">
        <p v-if="formError" class="idn-banner error" role="alert">{{ formError }}</p>
        <div class="idn-actions"><button class="idn-btn primary" type="button" :disabled="busy" @click="startSetup">{{ busy ? 'Working…' : 'Set up two-factor authentication' }}</button></div>
      </div>
    </template>
  </section>
</template>

<script setup>
import { ref, computed, watch, onMounted } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { groupSecret, recoveryCodesText } from './helpers.js';

const props = defineProps({
  status: { type: Object, default: null },
  loading: { type: Boolean, default: false },
  error: { type: String, default: '' },
  account: { type: String, default: '' },
  autostart: { type: Boolean, default: false },
});
const emit = defineEmits(['changed']);

const setup = ref(null);
const recoveryCodes = ref([]);
const saved = ref(false);
const code = ref('');
const password = ref('');
const formError = ref('');
const busy = ref(false);
const disabling = ref(false);

const copy = async (text) => {
  try {
    await navigator.clipboard.writeText(text);
    showToast('Copied', 'Copied to the clipboard.', 'success');
  } catch {
    showToast('Copy failed', 'Select the text and copy it manually.', 'error');
  }
};

const download = () => {
  const blob = new Blob([recoveryCodesText(recoveryCodes.value, props.account || 'your account')], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'lighthouse-recovery-codes.txt';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};

// Only an otpauth:// link may be offered to the authenticator app.
const setupLink = computed(() => (typeof setup.value?.otpauth_uri === 'string' && setup.value.otpauth_uri.startsWith('otpauth://') ? setup.value.otpauth_uri : ''));

// startSetup asks the server for a fresh secret. It is shown exactly once.
const startSetup = async () => {
  if (busy.value) return;
  formError.value = '';
  busy.value = true;
  const res = await api('/api/user/mfa/setup', { method: 'POST' });
  busy.value = false;
  if (res.ok) {
    setup.value = res.data;
    code.value = '';
  } else {
    formError.value = res.error;
  }
};

const cancelSetup = () => {
  setup.value = null;
  code.value = '';
  formError.value = '';
};

const confirmSetup = async () => {
  if (busy.value) return;
  formError.value = '';
  busy.value = true;
  const res = await api('/api/user/mfa/enable', { method: 'POST', body: { code: code.value.trim() } });
  busy.value = false;
  if (res.ok) {
    recoveryCodes.value = res.data?.recovery_codes ?? [];
    setup.value = null;
    code.value = '';
    saved.value = false;
    emit('changed');
  } else {
    formError.value = res.error;
  }
};

const finish = () => {
  recoveryCodes.value = [];
  saved.value = false;
};

const cancelDisable = () => {
  disabling.value = false;
  password.value = '';
  code.value = '';
  formError.value = '';
};

const disable = async () => {
  if (busy.value) return;
  formError.value = '';
  busy.value = true;
  const res = await api('/api/user/mfa/disable', { method: 'POST', body: { password: password.value, code: code.value.trim() } });
  busy.value = false;
  if (res.ok) {
    showToast('Two-factor authentication is off', 'You can turn it on again at any time.', 'success');
    cancelDisable();
    emit('changed');
  } else {
    formError.value = res.error;
  }
};

// When an administrator is sent here to enrol, start straight away.
const maybeAutostart = () => {
  if (props.autostart && props.status?.supported && !props.status.enabled && !setup.value && !recoveryCodes.value.length) startSetup();
};
onMounted(maybeAutostart);
watch(() => props.status, maybeAutostart);
</script>

<style src="./identity.css"></style>
<style scoped>
.idn-low { color: var(--warning); }
</style>
