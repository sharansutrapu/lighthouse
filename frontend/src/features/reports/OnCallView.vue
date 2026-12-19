<template>
  <div class="lh-page">
    <h1 class="lh-title">On-Call Rotations</h1>

    <form v-if="isAdmin" class="lh-card" novalidate @submit.prevent="createRot">
      <div class="lh-grid-4">
        <input v-model="name" placeholder="Rotation name" aria-label="Rotation name" class="lh-input" maxlength="128" :disabled="creating" />
        <select v-model="cadence" aria-label="Cadence" class="lh-input" :disabled="creating">
          <option value="weekly">Weekly</option>
          <option value="daily">Daily</option>
        </select>
        <input v-model="members" placeholder="alice, bob, carol" aria-label="Members (comma separated)" class="lh-input" :disabled="creating" />
        <button type="submit" class="lh-btn lh-btn-primary" :disabled="creating">{{ creating ? 'Adding…' : 'Add Rotation' }}</button>
      </div>
      <div v-if="formError" class="lh-alert lh-alert-err" role="alert">{{ formError }}</div>
    </form>

    <div v-if="error" class="lh-alert lh-alert-err" role="alert">
      {{ error }}
      <button type="button" class="lh-btn" style="margin-left: 0.75rem;" :disabled="loading" @click="load">Retry</button>
    </div>

    <div class="lh-card">
      <div v-if="loading && !rotations.length" class="lh-subtitle" role="status">Loading rotations…</div>
      <div v-else-if="!rotations.length && !error" class="lh-subtitle">No on-call rotations have been set up.</div>
      <div v-for="r in rotations" :key="r.id" class="lh-row">
        <div style="min-width: 0;">
          <strong style="color: var(--text-main);">{{ r.name }}</strong>
          <span class="lh-subtitle" style="margin-left: 0.4rem;">({{ r.cadence }})</span>
          <div style="font-size: 0.8rem; color: var(--success);">Current on-call: {{ r.current_on_call || 'nobody' }}</div>
          <div class="lh-subtitle" style="overflow-wrap: anywhere;">Rotation: {{ splitMembersCSV(r.members_csv).join(' → ') }}</div>
        </div>
        <button v-if="isAdmin" type="button" class="lh-btn lh-btn-danger" :disabled="deletingId === r.id" @click="removeRot(r)">{{ deletingId === r.id ? 'Deleting…' : 'Delete' }}</button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { sharedState, showToast } from '../../utils/sharedState'
import { confirmDialog } from '../../components/ui/useConfirm.js'
import { normalizeMembers, splitMembersCSV } from './reportsHelpers'

const rotations = ref([])
const name = ref('')
const cadence = ref('weekly')
const members = ref('')
const loading = ref(true)
const error = ref('')
const formError = ref('')
const creating = ref(false)
const deletingId = ref(0)
const isAdmin = computed(() => !!sharedState.currentUser?.is_admin)
let controller = null

async function load() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  error.value = ''
  const res = await api('/api/oncall/rotations', { signal: mine.signal })
  if (mine !== controller) return
  loading.value = false
  if (res.ok) rotations.value = res.data?.rotations || []
  else error.value = res.error || 'Rotations could not be loaded.'
}

async function createRot() {
  if (creating.value) return
  const cleanMembers = normalizeMembers(members.value)
  if (!name.value.trim()) formError.value = 'Enter a rotation name.'
  else if (!cleanMembers) formError.value = 'Add at least one member.'
  else formError.value = ''
  if (formError.value) return
  creating.value = true
  const res = await api('/api/oncall/rotations', { method: 'POST', body: { name: name.value.trim(), cadence: cadence.value, members_csv: cleanMembers } })
  creating.value = false
  if (!res.ok) {
    formError.value = res.error || 'The rotation could not be created.'
    return
  }
  name.value = ''
  members.value = ''
  showToast('Rotation added', 'The on-call rotation was created.', 'success')
  await load()
}

async function removeRot(r) {
  if (deletingId.value) return
  const ok = await confirmDialog({
    title: 'Delete rotation?',
    message: `Delete the "${r.name}" on-call rotation?`,
    confirmText: 'Delete',
    variant: 'danger',
  })
  if (!ok) return
  deletingId.value = r.id
  const res = await api(`/api/oncall/rotations/${encodeURIComponent(r.id)}`, { method: 'DELETE' })
  deletingId.value = 0
  if (res.ok) await load()
  else showToast('Delete failed', res.error || 'The rotation could not be deleted.', 'error')
}

onMounted(load)
onUnmounted(() => controller?.abort())
</script>