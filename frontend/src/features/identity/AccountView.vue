<template>
  <div class="idn-page animate-fade-in">
    <div class="idn-header glass">
      <div>
        <h1>Account &amp; security</h1>
        <p>
          Signed in as <strong>{{ sharedState.currentUser?.username || '…' }}</strong>
          <span v-if="sharedState.currentUser?.is_admin" class="badge badge-dim" style="margin-left: 0.4rem;">Administrator</span>
        </p>
      </div>
      <router-link v-if="sharedState.currentUser?.is_admin" to="/admin/identity" class="idn-btn">Identity settings</router-link>
    </div>

    <p v-if="needsEnrolment" class="idn-banner warn" role="status">
      Two-factor authentication is required for your account before you can use the rest of LightHouse. Set it up in the section below.
    </p>

    <MfaCard
      :status="mfa"
      :loading="mfaLoading"
      :error="mfaError"
      :account="sharedState.currentUser?.username || ''"
      :autostart="needsEnrolment"
      @changed="loadMfa"
    />
    <PasswordCard :supported="mfa ? mfa.supported : true" />
    <SessionsCard />
    <TokensCard :mfa-enabled="!!mfa?.enabled" />
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { api } from '../_shared/api.js';
import { sharedState, fetchCurrentUser } from '../../utils/sharedState';
import MfaCard from './MfaCard.vue';
import PasswordCard from './PasswordCard.vue';
import SessionsCard from './SessionsCard.vue';
import TokensCard from './TokensCard.vue';

const route = useRoute();
const router = useRouter();

const mfa = ref(null);
const mfaLoading = ref(false);
const mfaError = ref('');

// Administrators are sent here with ?enrol=mfa while the policy requires MFA
// and they have none; the banner and the automatic start go away once it is on.
const needsEnrolment = computed(() => (mfa.value?.supported ?? true) && !mfa.value?.enabled && (route.query.enrol === 'mfa' || !!mfa.value?.enrolment_required));

const loadMfa = async () => {
  mfaLoading.value = true;
  mfaError.value = '';
  const res = await api('/api/user/mfa');
  mfaLoading.value = false;
  if (res.ok) {
    mfa.value = res.data;
    if (res.data.enabled && route.query.enrol) router.replace({ path: route.path, query: {} });
  } else {
    mfaError.value = res.error;
  }
};

onMounted(async () => {
  if (!sharedState.currentUser) await fetchCurrentUser();
  await loadMfa();
});
</script>

<style src="./identity.css"></style>
