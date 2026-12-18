<template>
  <div class="lh-page">
    <h1 class="lh-title">On-Call Rotations</h1>

    <div class="lh-card">
      <div class="lh-grid-4">
        <input v-model="name" placeholder="Rotation name" class="lh-input" />
        <select v-model="cadence" class="lh-input">
          <option value="weekly">Weekly</option>
          <option value="daily">Daily</option>
        </select>
        <input v-model="members" placeholder="alice, bob, carol" class="lh-input" />
        <button @click="createRot" class="lh-btn lh-btn-primary">Add Rotation</button>
      </div>
    </div>

    <div class="lh-card">
      <div v-for="r in rotations" :key="r.id" class="lh-row">
        <div>
          <strong style="color: var(--text-main);">{{ r.name }}</strong>
          <span class="lh-subtitle" style="margin-left: 0.4rem;">({{ r.cadence }})</span>
          <div style="font-size: 0.8rem; color: var(--success);">Current on-call: {{ r.current_on_call }}</div>
        </div>
        <button @click="removeRot(r.id)" class="lh-btn lh-btn-danger">Delete</button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { api } from '../_shared/api.js'

const rotations = ref([])
const name = ref('')
const cadence = ref('weekly')
const members = ref('')

async function load() {
  const res = await api('/api/oncall/rotations')
  if (res.ok) rotations.value = res.data?.rotations || []
}

async function createRot() {
  if (!name.value || !members.value) return
  await api('/api/oncall/rotations', { method: 'POST', body: { name: name.value, cadence: cadence.value, members_csv: members.value } })
  name.value = ''
  members.value = ''
  await load()
}

async function removeRot(id) {
  await api(`/api/oncall/rotations/${id}`, { method: 'DELETE' })
  await load()
}

onMounted(load)
</script>
