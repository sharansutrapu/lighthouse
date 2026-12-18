<template>
  <div class="p-6 max-w-4xl mx-auto space-y-6">
    <h1 class="text-2xl font-bold text-white">On-Call Rotations</h1>

    <div class="p-4 rounded-xl bg-slate-900 border border-slate-800 grid grid-cols-1 sm:grid-cols-4 gap-2">
      <input v-model="name" placeholder="Rotation name" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
      <select v-model="cadence" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white">
        <option value="weekly">Weekly</option>
        <option value="daily">Daily</option>
      </select>
      <input v-model="members" placeholder="alice, bob, carol" class="px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-sm text-white" />
      <button @click="createRot" class="px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs">Add Rotation</button>
    </div>

    <div class="space-y-2">
      <div v-for="r in rotations" :key="r.id" class="p-4 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between">
        <div>
          <div class="font-semibold text-white">{{ r.name }} <span class="text-xs text-slate-400">({{ r.cadence }})</span></div>
          <div class="text-xs text-emerald-300">Current on-call: {{ r.current_on_call }}</div>
        </div>
        <button @click="removeRot(r.id)" class="text-xs text-red-400 hover:text-red-300">Delete</button>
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
