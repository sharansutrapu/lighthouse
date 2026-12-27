<template>
  <Teleport to="body">
    <Transition name="fade">
      <div v-if="open" class="modal-overlay sd-overlay" @click.self="close">
        <form
          ref="dialogRef"
          class="modal-content shadow-2xl sd-dialog"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="ids.title"
          tabindex="-1"
          novalidate
          @submit.prevent="submit"
          @keydown.esc.stop="close"
          @keydown="trapFocus"
        >
          <div class="modal-header">
            <h3 :id="ids.title">Suppress a vulnerability</h3>
          </div>
          <p class="sd-hint">
            A suppressed finding is hidden from scan results, alerts, gates and the attention queue until the suppression
            expires. The stored scan is never changed.
          </p>

          <div class="sd-field">
            <label :for="ids.vuln">Vulnerability ID</label>
            <input
              :id="ids.vuln"
              ref="vulnRef"
              v-model="form.vulnId"
              class="sd-input mono"
              autocomplete="off"
              spellcheck="false"
              placeholder="CVE-2024-12345"
              :aria-invalid="errors.vulnId ? 'true' : 'false'"
              :aria-describedby="errors.vulnId ? ids.vulnErr : undefined"
            />
            <p v-if="errors.vulnId" :id="ids.vulnErr" class="sd-error">{{ errors.vulnId }}</p>
          </div>

          <fieldset class="sd-field sd-scope">
            <legend>Applies to</legend>
            <label class="sd-radio">
              <input type="radio" value="image" v-model="form.scope" />
              <span v-if="image">This image only <code class="sd-code">{{ image }}</code></span>
              <span v-else>Specific image</span>
            </label>
            <div v-if="!image && form.scope === 'image'" class="sd-sub-field">
              <label :for="ids.image" class="sd-sr-only">Image reference</label>
              <input
                :id="ids.image"
                ref="imageRef"
                v-model="form.image"
                class="sd-input mono"
                autocomplete="off"
                spellcheck="false"
                placeholder="nginx:1.27"
                :aria-invalid="errors.scope ? 'true' : 'false'"
              />
            </div>
            <label v-if="isAdmin" class="sd-radio">
              <input type="radio" value="global" v-model="form.scope" />
              <span>Every image</span>
            </label>
            <p v-if="errors.scope" class="sd-error">{{ errors.scope }}</p>
          </fieldset>

          <div class="sd-field">
            <label :for="ids.reason">Reason</label>
            <textarea
              :id="ids.reason"
              ref="reasonRef"
              v-model="form.reason"
              class="sd-input"
              rows="3"
              maxlength="500"
              placeholder="For example: the vulnerable code path is not reachable in this service"
              :aria-invalid="errors.reason ? 'true' : 'false'"
              :aria-describedby="errors.reason ? ids.reasonErr : undefined"
            ></textarea>
            <p v-if="errors.reason" :id="ids.reasonErr" class="sd-error">{{ errors.reason }}</p>
          </div>

          <div class="sd-row">
            <div class="sd-field">
              <label :for="ids.days">Expires after</label>
              <select :id="ids.days" v-model.number="form.days" class="sd-input">
                <option v-for="p in presets" :key="p.days" :value="p.days">{{ p.label }}</option>
              </select>
              <p v-if="errors.days" class="sd-error">{{ errors.days }}</p>
            </div>
            <div class="sd-field">
              <label :for="ids.owner">Owner <span class="sd-optional">(optional)</span></label>
              <input
                :id="ids.owner"
                v-model="form.owner"
                class="sd-input"
                maxlength="100"
                autocomplete="off"
                placeholder="Defaults to you"
              />
              <p v-if="errors.owner" class="sd-error">{{ errors.owner }}</p>
            </div>
          </div>

          <p v-if="serverError" class="sd-error sd-banner" role="alert">{{ serverError }}</p>

          <div class="modal-actions sd-actions">
            <button type="button" class="modal-btn cancel" @click="close">Cancel</button>
            <button type="submit" class="modal-btn confirm" :disabled="saving">{{ saving ? 'Saving…' : 'Suppress' }}</button>
          </div>
        </form>
      </div>
    </Transition>
  </Teleport>
</template>

<script setup>
// Dialog to suppress one vulnerability: a reason and an expiry (at most a year)
// are required, so accepted risk is always revisited.
import { ref, reactive, watch, nextTick } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { EXPIRY_PRESETS, newSuppressionForm, validateSuppression, suppressionBody } from './scanLogic.js';
import { useModalFocus } from './useModalFocus.js';

const props = defineProps({
  open: { type: Boolean, default: false },
  vulnId: { type: String, default: '' },
  image: { type: String, default: '' },
  isAdmin: { type: Boolean, default: false },
});
const emit = defineEmits(['close', 'saved']);

const uid = globalThis.crypto.randomUUID().slice(0, 8);
const ids = {
  title: `sd-title-${uid}`,
  vuln: `sd-vuln-${uid}`,
  vulnErr: `sd-vuln-err-${uid}`,
  image: `sd-image-${uid}`,
  reason: `sd-reason-${uid}`,
  reasonErr: `sd-reason-err-${uid}`,
  days: `sd-days-${uid}`,
  owner: `sd-owner-${uid}`,
};
const presets = EXPIRY_PRESETS;

const dialogRef = ref(null);
const vulnRef = ref(null);
const imageRef = ref(null);
const reasonRef = ref(null);
const form = reactive(newSuppressionForm());
const errors = ref({});
const serverError = ref('');
const saving = ref(false);

// A known vulnerability ID is prefilled, so the reason is what the user types
// next; otherwise the ID is.
const { trapFocus } = useModalFocus(() => props.open, dialogRef, () => (props.vulnId ? reasonRef.value : vulnRef.value));

const close = () => {
  if (!saving.value) emit('close');
};

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) return;
    Object.assign(
      form,
      newSuppressionForm({
        vulnId: props.vulnId,
        image: props.image,
        scope: !props.image && props.isAdmin ? 'global' : 'image',
      }),
    );
    errors.value = {};
    serverError.value = '';
    saving.value = false;
  },
  { immediate: true },
);

const focusFirstError = async () => {
  await nextTick();
  const order = [['vulnId', vulnRef], ['scope', imageRef], ['reason', reasonRef]];
  for (const [key, el] of order) {
    if (errors.value[key] && el.value) {
      el.value.focus();
      return;
    }
  }
};

const submit = async () => {
  if (saving.value) return;
  const check = validateSuppression(form, { isAdmin: props.isAdmin });
  errors.value = check.errors;
  serverError.value = '';
  if (!check.ok) {
    focusFirstError();
    return;
  }
  saving.value = true;
  const res = await api('/api/scans/suppressions', { method: 'POST', body: suppressionBody(form) });
  saving.value = false;
  if (!res.ok) {
    serverError.value = res.error;
    return;
  }
  showToast('Suppressed', `${res.data?.vuln_id || form.vulnId} is hidden until it expires.`, 'success');
  emit('saved', res.data);
  emit('close');
};
</script>

<style scoped>
.sd-overlay { z-index: 1100; }
.sd-dialog { width: min(520px, 100%); max-width: 520px; max-height: 90vh; overflow-y: auto; }
.sd-hint { color: var(--text-dim); font-size: 0.85rem; line-height: 1.45; margin: 0 0 1rem; }
.sd-field { display: flex; flex-direction: column; gap: 0.35rem; margin-bottom: 0.9rem; min-width: 0; }
.sd-field label, .sd-field legend { font-size: 0.78rem; font-weight: 700; color: var(--text-dim); }
.sd-optional { font-weight: 500; color: var(--text-mute); }
.sd-input {
  width: 100%;
  box-sizing: border-box;
  padding: 0.6rem 0.75rem;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--bg-input);
  color: var(--text-main);
  font: inherit;
  font-size: 0.9rem;
}
.sd-input:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.sd-input[aria-invalid='true'] { border-color: var(--error); }
textarea.sd-input { resize: vertical; min-height: 4.5rem; }
.sd-scope { border: 0; padding: 0; margin: 0 0 0.9rem; }
.sd-radio { display: flex; gap: 0.55rem; align-items: flex-start; font-size: 0.88rem; font-weight: 500; color: var(--text-main); cursor: pointer; }
.sd-sub-field { margin: 0.25rem 0 0.35rem 1.45rem; }
.sd-sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.sd-code { display: block; color: var(--text-mute); font-size: 0.75rem; word-break: break-all; }
.sd-row { display: grid; grid-template-columns: 1fr 1fr; gap: 0.9rem; }
.sd-error { color: var(--error); font-size: 0.78rem; margin: 0; }
.sd-banner { padding: 0.6rem 0.75rem; border-radius: var(--radius-md); background: rgba(var(--error-rgb), 0.1); }
.sd-actions { margin-top: 1.25rem; }
.sd-actions .modal-btn:disabled { opacity: 0.6; cursor: not-allowed; transform: none; }
@media (max-width: 520px) {
  .sd-row { grid-template-columns: 1fr; }
}
</style>
