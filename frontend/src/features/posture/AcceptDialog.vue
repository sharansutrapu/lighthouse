<template>
  <PstModal title="Accept this risk" :busy="saving" @close="$emit('close')">
    <p class="pst-dim" style="margin-top: 0">
      <strong>{{ finding.title }}</strong> on <strong>{{ finding.subject }}</strong> will stay out of the score and out of the
      attention inbox until the acceptance expires or the finding goes away. The decision is recorded in the audit log.
    </p>

    <form id="pst-accept-form" novalidate @submit.prevent="submit">
      <div class="pst-field">
        <label class="pst-label" for="pst-accept-reason">Reason</label>
        <textarea
          id="pst-accept-reason"
          v-model="reason"
          class="pst-input"
          data-autofocus
          rows="3"
          :maxlength="ACCEPT_REASON_MAX"
          :aria-invalid="problem && touched ? 'true' : undefined"
          aria-describedby="pst-accept-reason-help"
          placeholder="Why is this acceptable for now?"
        ></textarea>
        <div id="pst-accept-reason-help" class="pst-muted pst-small">{{ reason.length }} / {{ ACCEPT_REASON_MAX }}</div>
      </div>

      <div class="pst-field">
        <label class="pst-label" for="pst-accept-days">Accept for (days, at most {{ ACCEPT_MAX_DAYS }})</label>
        <input id="pst-accept-days" v-model.number="days" class="pst-input" type="number" min="1" :max="ACCEPT_MAX_DAYS" inputmode="numeric" />
        <div class="pst-preset" role="group" aria-label="Common durations">
          <button v-for="n in ACCEPT_PRESETS" :key="n" type="button" :aria-pressed="days === n ? 'true' : 'false'" @click="days = n">
            {{ n }} days
          </button>
        </div>
        <div v-if="untilText" class="pst-muted pst-small" style="margin-top: 0.4rem">Expires on {{ untilText }}.</div>
      </div>

      <div v-if="problem && touched" class="pst-notice pst-notice-error" role="alert">{{ problem }}</div>
      <div v-if="serverError" class="pst-notice pst-notice-error" role="alert">{{ serverError }}</div>
    </form>

    <template #footer>
      <button type="button" class="btn pst-btn-secondary" :disabled="saving" @click="$emit('close')">Cancel</button>
      <button type="submit" form="pst-accept-form" class="btn pst-btn-primary" :disabled="saving">
        {{ saving ? 'Saving…' : 'Accept risk' }}
      </button>
    </template>
  </PstModal>
</template>

<script setup>
// Administrators accept a finding for a limited time. The checks here only
// save a round trip; the server validates the reason and the duration again.
import { computed, ref } from 'vue';
import { api } from '../_shared/api.js';
import {
  ACCEPT_DEFAULT_DAYS,
  ACCEPT_MAX_DAYS,
  ACCEPT_PRESETS,
  ACCEPT_REASON_MAX,
  acceptUntil,
  validateAccept,
} from './postureHelpers.js';
import PstModal from './PstModal.vue';
import './posture.css';

const props = defineProps({
  finding: { type: Object, required: true },
});
const emit = defineEmits(['close', 'done']);

const reason = ref('');
const days = ref(ACCEPT_DEFAULT_DAYS);
const touched = ref(false);
const saving = ref(false);
const serverError = ref('');

const problem = computed(() => validateAccept({ reason: reason.value, days: days.value }));
const untilText = computed(() => (problem.value.startsWith('Choose') || !Number.isInteger(days.value) ? '' : acceptUntil(days.value).toLocaleDateString()));

const submit = async () => {
  touched.value = true;
  serverError.value = '';
  if (problem.value) return;
  saving.value = true;
  const res = await api(`/api/posture/findings/${encodeURIComponent(props.finding.id)}/accept`, {
    method: 'POST',
    body: { reason: reason.value.trim(), days: days.value },
  });
  saving.value = false;
  if (res.ok) {
    emit('done', res.data);
  } else {
    serverError.value = res.error;
  }
};
</script>
