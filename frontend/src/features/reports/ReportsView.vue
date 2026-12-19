<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">Operations Reports</h1>
        <p class="lh-subtitle">
          Availability, incidents, changes, security scans, backups, and capacity.
          <span v-if="report?.generated_at">Generated {{ timeAgo(report.generated_at) }}.</span>
        </p>
      </div>
      <div class="lh-actions">
        <select v-model="windowVal" class="lh-input" aria-label="Report window" :disabled="loading">
          <option value="24h">{{ formatReportWindowLabel('24h') }}</option>
          <option value="7d">{{ formatReportWindowLabel('7d') }}</option>
          <option value="30d">{{ formatReportWindowLabel('30d') }}</option>
        </select>
        <button type="button" class="lh-btn" :disabled="!!downloading" @click="download('csv')">{{ downloading === 'csv' ? 'Preparing…' : 'Export CSV' }}</button>
        <button type="button" class="lh-btn lh-btn-primary" :disabled="!!downloading" @click="download('html')">{{ downloading === 'html' ? 'Preparing…' : 'Download printable HTML' }}</button>
      </div>
    </div>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">
      {{ error }}
      <button type="button" class="lh-btn" style="margin-left: 0.75rem;" :disabled="loading" @click="load">Retry</button>
    </div>
    <div v-else-if="loading && !report" class="lh-subtitle" role="status">Building report…</div>

    <div v-if="report" class="lh-grid-2" :aria-busy="loading ? 'true' : undefined" :style="{ opacity: loading ? 0.6 : 1 }">
      <div v-for="s in report.sections" :key="s.id" class="lh-card">
        <strong style="color: var(--text-main); font-size: 0.92rem;">{{ s.title }}</strong>
        <div class="lh-subtitle">{{ s.summary }}</div>
      </div>
      <div v-if="!report.sections?.length" class="lh-subtitle">This report has no sections.</div>
    </div>

    <h2 class="rp-section">Scheduled delivery</h2>
    <form class="lh-card" novalidate @submit.prevent="createSubscription">
      <div class="lh-grid-3">
        <input v-model="form.name" class="lh-input" placeholder="Subscription name" aria-label="Subscription name" maxlength="128" :disabled="creating" />
        <select v-model="form.window" class="lh-input" aria-label="Report window" :disabled="creating">
          <option value="24h">Last 24 Hours</option>
          <option value="7d">Last 7 Days</option>
          <option value="30d">Last 30 Days</option>
        </select>
        <select v-model="form.schedule" class="lh-input" aria-label="Schedule" :disabled="creating">
          <option value="daily">Daily</option>
          <option value="weekly">Weekly</option>
          <option value="monthly">Monthly</option>
        </select>
        <select v-model="form.channel" class="lh-input" aria-label="Channel" :disabled="creating">
          <option v-for="c in REPORT_CHANNELS" :key="c.value" :value="c.value">{{ c.label }}</option>
        </select>
        <input v-model="form.recipient" class="lh-input" :placeholder="recipientPlaceholder" aria-label="Recipient" autocomplete="off" :disabled="creating" />
        <button type="submit" class="lh-btn lh-btn-primary" :disabled="creating">{{ creating ? 'Adding…' : 'Add subscription' }}</button>
      </div>
      <div v-if="formError" class="lh-alert lh-alert-err" role="alert">{{ formError }}</div>
    </form>

    <div class="lh-card">
      <div v-if="subsError" class="lh-alert lh-alert-err" role="alert">{{ subsError }}</div>
      <div v-else-if="subsLoading && !subscriptions.length" class="lh-subtitle" role="status">Loading subscriptions…</div>
      <div v-else-if="!subscriptions.length" class="lh-subtitle">No scheduled reports yet.</div>
      <div v-for="s in subscriptions" :key="s.id" class="lh-row">
        <div style="min-width: 0;">
          <strong style="color: var(--text-main);">{{ s.name }}</strong>
          <div class="lh-subtitle" style="overflow-wrap: anywhere;">
            {{ s.schedule }} · {{ formatReportWindowLabel(s.window) }} · {{ s.channel }} · {{ maskRecipient(s) }} ·
            {{ s.last_sent_at ? `last sent ${timeAgo(s.last_sent_at)}` : 'not sent yet' }}
          </div>
        </div>
        <div class="lh-actions">
          <button type="button" class="lh-btn" :disabled="sendingId === s.id || deletingId === s.id" @click="sendNow(s)">{{ sendingId === s.id ? 'Sending…' : 'Send now' }}</button>
          <button type="button" class="lh-btn lh-btn-danger" :disabled="sendingId === s.id || deletingId === s.id" @click="removeSubscription(s)">{{ deletingId === s.id ? 'Deleting…' : 'Delete' }}</button>
        </div>
      </div>
    </div>

    <div v-if="runs.length" class="lh-card">
      <strong style="color: var(--text-main); font-size: 0.92rem;">Recent deliveries</strong>
      <div v-for="r in runs" :key="r.id" class="lh-row">
        <span class="lh-subtitle" style="margin: 0;">{{ timeAgo(r.created_at) }} · {{ r.triggered_by || 'system' }} · {{ formatReportWindowLabel(r.window) }}</span>
        <span class="lh-badge" :class="r.status === 'failed' ? 'lh-badge-danger' : 'lh-badge-ok'">{{ r.status }}</span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, watch, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { timeAgo } from '../_shared/format.js'
import { downloadFromApi } from '../supply/download.js'
import { showToast } from '../../utils/sharedState'
import { confirmDialog } from '../../components/ui/useConfirm.js'
import { formatReportWindowLabel, REPORT_CHANNELS, validateReportSubscription } from './reportsHelpers'

const windowVal = ref('7d')
const report = ref(null)
const loading = ref(true)
const error = ref('')
const downloading = ref('')
let controller = null

const subscriptions = ref([])
const runs = ref([])
const subsLoading = ref(true)
const subsError = ref('')
const form = reactive({ name: '', window: '7d', schedule: 'weekly', channel: 'email', recipient: '' })
const formError = ref('')
const creating = ref(false)
const sendingId = ref(0)
const deletingId = ref(0)
let subsController = null

const recipientPlaceholder = computed(() => REPORT_CHANNELS.find((c) => c.value === form.channel)?.placeholder || '')

// Webhook URLs carry secrets, so only the host is shown.
function maskRecipient(s) {
  if (s.channel === 'email') return s.recipient
  try {
    return new URL(s.recipient).host
  } catch {
    return 'webhook'
  }
}

async function load() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const res = await api(`/api/reports/preview?window=${encodeURIComponent(windowVal.value)}`, { signal: mine.signal })
  if (mine !== controller) return
  loading.value = false
  if (res.ok) report.value = res.data
  else error.value = res.error || 'The report could not be built.'
}

async function loadSubscriptions() {
  subsController?.abort()
  const mine = (subsController = new AbortController())
  subsLoading.value = true
  subsError.value = ''
  const [subs, history] = await Promise.all([
    api('/api/reports/subscriptions', { signal: mine.signal }),
    api('/api/reports/runs', { signal: mine.signal }),
  ])
  if (mine !== subsController) return
  subsLoading.value = false
  if (subs.ok) subscriptions.value = subs.data?.subscriptions || []
  else subsError.value = subs.error || 'Subscriptions could not be loaded.'
  if (history.ok) runs.value = history.data?.runs || []
}

async function download(format) {
  if (downloading.value) return
  downloading.value = format
  try {
    await downloadFromApi(`/api/reports/preview?format=${format}&window=${encodeURIComponent(windowVal.value)}`, `lighthouse-report-${windowVal.value}.${format}`)
  } catch (e) {
    showToast('Download failed', e?.message || 'The report could not be downloaded.', 'error')
  } finally {
    downloading.value = ''
  }
}

async function createSubscription() {
  if (creating.value) return
  formError.value = validateReportSubscription(form)
  if (formError.value) return
  creating.value = true
  const res = await api('/api/reports/subscriptions', {
    method: 'POST',
    body: { name: form.name.trim(), window: form.window, schedule: form.schedule, channel: form.channel, recipient: form.recipient.trim() },
  })
  creating.value = false
  if (!res.ok) {
    formError.value = res.error || 'The subscription could not be created.'
    return
  }
  form.name = ''
  form.recipient = ''
  showToast('Subscription added', 'The report will be delivered on schedule.', 'success')
  await loadSubscriptions()
}

async function sendNow(s) {
  if (sendingId.value) return
  sendingId.value = s.id
  const res = await api('/api/reports/send', { method: 'POST', body: { subscription_id: s.id } })
  sendingId.value = 0
  if (res.ok) showToast('Report sent', `"${s.name}" was delivered.`, 'success')
  else showToast('Delivery failed', res.error || 'The report could not be delivered.', 'error')
  const history = await api('/api/reports/runs')
  if (history.ok) runs.value = history.data?.runs || []
}

async function removeSubscription(s) {
  if (deletingId.value) return
  const ok = await confirmDialog({
    title: 'Delete subscription?',
    message: `Stop delivering "${s.name}"? Past deliveries stay in the history.`,
    confirmText: 'Delete',
    variant: 'danger',
  })
  if (!ok) return
  deletingId.value = s.id
  const res = await api(`/api/reports/subscriptions/${encodeURIComponent(s.id)}`, { method: 'DELETE' })
  deletingId.value = 0
  if (res.ok) {
    subscriptions.value = subscriptions.value.filter((x) => x.id !== s.id)
  } else {
    showToast('Delete failed', res.error || 'The subscription could not be deleted.', 'error')
  }
}

watch(windowVal, load)
onMounted(() => {
  load()
  loadSubscriptions()
})
onUnmounted(() => {
  controller?.abort()
  subsController?.abort()
})
</script>

<style scoped>
.rp-section { margin: 0.5rem 0 0; font-size: 1.1rem; color: var(--text-main); }
</style>
