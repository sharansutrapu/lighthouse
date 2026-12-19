<template>
  <section class="al-panel" aria-label="Notification channels">
    <div class="al-toolbar">
      <p class="al-hint">
        Where alerts can be sent. Each rule picks the channels it uses. Credentials are stored sealed and are never shown
        again: leave a field empty to keep what is saved. “Send test” uses the saved settings.
      </p>
      <button type="button" class="al-btn" :disabled="loading" @click="load()">
        {{ loading ? 'Refreshing…' : 'Refresh' }}
      </button>
    </div>

    <div v-if="error" class="al-state error" role="alert">
      <strong>Could not load the channels</strong>
      <span>{{ error }}</span>
      <button type="button" class="al-btn" @click="load">Try again</button>
    </div>
    <div v-else-if="!loaded" class="al-state" aria-busy="true">Loading channels…</div>
    <div v-else class="al-cards">
      <article v-for="ch in channels" :key="ch.id" class="al-card" :aria-label="ch.label">
        <div class="al-card-head">
          <h4>{{ ch.label }}</h4>
          <span class="badge" :class="ch.configured ? 'badge-success' : 'badge-dim'">
            {{ ch.configured ? 'Configured' : 'Not configured' }}
          </span>
        </div>
        <p v-if="ch.note" class="al-hint">{{ ch.note }}</p>

        <form v-if="ch.kind === 'native'" class="al-form" autocomplete="off" @submit.prevent="save(ch)">
          <div v-for="f in ch.fields" :key="f.name" class="al-field">
            <label :for="`al-ch-${ch.id}-${f.name}`">{{ f.label }}<span v-if="f.required" aria-hidden="true"> *</span></label>
            <input
              :id="`al-ch-${ch.id}-${f.name}`"
              v-model="forms[ch.id][f.name]"
              class="al-input"
              :type="f.secret ? 'password' : 'text'"
              :autocomplete="f.secret ? 'new-password' : 'off'"
              spellcheck="false"
              :placeholder="f.secret && f.has_value ? 'Saved. Type to replace it' : ''"
            />
            <small v-if="f.help">{{ f.help }}</small>
          </div>
          <div class="al-actions">
            <button type="submit" class="al-btn primary" :disabled="isBusy(ch)">Save</button>
            <button type="button" class="al-btn" :disabled="!ch.configured || isBusy(ch)" @click="test(ch)">
              {{ busy[ch.id] === 'test' ? 'Sending…' : 'Send test' }}
            </button>
            <template v-if="hasStored(ch)">
              <button
                v-if="confirmClear !== ch.id"
                type="button"
                class="al-btn danger"
                :disabled="isBusy(ch)"
                @click="confirmClear = ch.id"
              >
                Remove
              </button>
              <template v-else>
                <button type="button" class="al-btn danger" :disabled="isBusy(ch)" @click="clear(ch)">Confirm remove</button>
                <button type="button" class="al-btn" @click="confirmClear = ''">Cancel</button>
              </template>
            </template>
          </div>
        </form>
        <div v-else class="al-actions">
          <button type="button" class="al-btn" :disabled="!ch.configured || isBusy(ch)" @click="test(ch)">
            {{ busy[ch.id] === 'test' ? 'Sending…' : 'Send test' }}
          </button>
        </div>

        <p v-if="results[ch.id]" role="status" :class="results[ch.id].ok ? 'al-ok' : 'al-bad'">{{ results[ch.id].text }}</p>
      </article>
    </div>
  </section>
</template>

<script setup>
// Notification channels. Slack, Teams, Google Chat, generic webhook and email
// are still configured under Settings; they appear here with their status and a
// test button. ntfy, Telegram, Discord and Pushover are configured here.
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { channelChanges, channelInitialValues, channelMissing, testOutcome } from './helpers.js';

const channels = ref([]);
const forms = reactive({});
const busy = reactive({});
const results = reactive({});
const loading = ref(false);
const loaded = ref(false);
const error = ref('');
const confirmClear = ref('');
let sequence = 0;

const hasStored = (ch) => (ch.fields || []).some((f) => f.has_value);
// A boolean on purpose: Vue treats an empty string as a present `disabled` attribute.
const isBusy = (ch) => !!busy[ch.id];

function adopt(view) {
  forms[view.id] = channelInitialValues(view);
}

async function load() {
  const mine = ++sequence;
  loading.value = true;
  const res = await api('/api/admin/alerts/channels');
  if (mine !== sequence) return;
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  error.value = '';
  channels.value = res.data || [];
  channels.value.forEach(adopt);
  loaded.value = true;
}

// replace swaps in the channel the server returned after a change.
function replace(view) {
  const at = channels.value.findIndex((c) => c.id === view.id);
  if (at >= 0) channels.value.splice(at, 1, view);
  adopt(view);
}

async function save(ch) {
  if (busy[ch.id]) return;
  const missing = channelMissing(ch, forms[ch.id]);
  if (missing.length) {
    results[ch.id] = { ok: false, text: `Fill in: ${missing.join(', ')}.` };
    return;
  }
  const values = channelChanges(ch, forms[ch.id]);
  if (!Object.keys(values).length) {
    results[ch.id] = { ok: true, text: 'Nothing to save.' };
    return;
  }
  busy[ch.id] = 'save';
  const res = await api(`/api/admin/alerts/channels/${encodeURIComponent(ch.id)}`, { method: 'PUT', body: { values } });
  busy[ch.id] = '';
  if (!res.ok) {
    results[ch.id] = { ok: false, text: res.error };
    return;
  }
  replace(res.data);
  results[ch.id] = { ok: true, text: 'Saved.' };
  showToast('Saved', `${ch.label} settings updated`, 'success');
}

async function test(ch) {
  if (busy[ch.id]) return;
  busy[ch.id] = 'test';
  results[ch.id] = null;
  const res = await api(`/api/admin/alerts/channels/${encodeURIComponent(ch.id)}/test`, { method: 'POST' });
  busy[ch.id] = '';
  results[ch.id] = testOutcome(res);
}

async function clear(ch) {
  if (busy[ch.id]) return;
  confirmClear.value = '';
  busy[ch.id] = 'clear';
  const res = await api(`/api/admin/alerts/channels/${encodeURIComponent(ch.id)}`, { method: 'DELETE' });
  busy[ch.id] = '';
  if (!res.ok) {
    results[ch.id] = { ok: false, text: res.error };
    return;
  }
  replace(res.data);
  results[ch.id] = { ok: true, text: 'Settings removed.' };
}

onMounted(load);
onBeforeUnmount(() => {
  sequence += 1;
});
</script>

<style scoped src="./alerting.css"></style>
