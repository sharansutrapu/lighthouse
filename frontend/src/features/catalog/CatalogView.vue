<template>
  <div class="lh-page">
    <div class="lh-header">
      <div>
        <h1 class="lh-title">App Catalog</h1>
        <p class="lh-subtitle">One-click Compose templates with plan preview and generated secrets.</p>
      </div>
      <div class="lh-actions">
        <input v-model="query" type="search" placeholder="Search templates..." aria-label="Search templates" class="lh-input" />
        <select v-model="category" aria-label="Filter by category" class="lh-input">
          <option value="">All Categories</option>
          <option v-for="c in categories" :key="c" :value="c">{{ c }}</option>
        </select>
        <button v-if="isAdmin" type="button" class="lh-btn" @click="openImport">Import templates</button>
      </div>
    </div>

    <div v-if="loadError" class="lh-alert lh-alert-err" role="alert">
      {{ loadError }}
      <button type="button" class="lh-btn" style="margin-left: 0.75rem;" :disabled="loading" @click="loadTemplates">Retry</button>
    </div>
    <div v-else-if="loading" class="lh-subtitle" role="status">Loading templates…</div>
    <div v-else-if="!templates.length" class="lh-subtitle">The catalog has no templates yet.</div>
    <div v-else-if="!filtered.length" class="lh-subtitle">No templates match your search.</div>

    <div class="lh-grid-3">
      <div v-for="t in filtered" :key="t.slug" class="lh-card" style="justify-content: space-between;">
        <div>
          <div class="lh-header">
            <strong style="color: var(--text-main); overflow-wrap: anywhere;">{{ t.name }}</strong>
            <span class="lh-badge lh-badge-info">{{ t.category }}</span>
          </div>
          <p class="lh-subtitle">{{ t.description }}</p>
        </div>
        <div class="lh-actions">
          <button type="button" class="lh-btn lh-btn-primary" @click="selectTemplate(t)">Configure &amp; Deploy</button>
          <button
            v-if="isAdmin && !t.builtin"
            type="button"
            class="lh-btn lh-btn-danger"
            :disabled="deleting === t.slug"
            @click="deleteTemplate(t)"
          >{{ deleting === t.slug ? 'Deleting…' : 'Delete' }}</button>
        </div>
      </div>
    </div>

    <div v-if="selected" class="lh-modal-backdrop" @mousedown.self="closeDeploy">
      <div
        ref="deployDialog"
        class="lh-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="catalog-deploy-title"
        tabindex="-1"
        @keydown.esc.stop="closeDeploy"
        @keydown="trapDeployFocus"
      >
        <div class="lh-header">
          <h2 id="catalog-deploy-title" class="lh-title" style="font-size: 1.15rem;">Deploy {{ selected.name }}</h2>
          <button type="button" class="lh-btn" :disabled="busy !== ''" @click="closeDeploy">Close</button>
        </div>

        <form style="display: flex; flex-direction: column; gap: 0.75rem;" novalidate @submit.prevent="deploy">
          <div style="display: flex; flex-direction: column; gap: 0.25rem;">
            <label class="lh-subtitle" for="catalog-stack-name">Stack Name</label>
            <input id="catalog-stack-name" v-model="stackName" class="lh-input" autocomplete="off" spellcheck="false" :aria-invalid="nameError ? 'true' : undefined" :disabled="deployed" />
            <span v-if="nameError" class="lh-subtitle" style="color: var(--error);">{{ nameError }}</span>
          </div>
          <div v-for="p in selectedParams" :key="p.name" style="display: flex; flex-direction: column; gap: 0.25rem;">
            <label class="lh-subtitle" :for="`catalog-param-${p.name}`">{{ p.label || p.name }}<span v-if="p.required"> *</span></label>
            <input
              :id="`catalog-param-${p.name}`"
              v-model="paramValues[p.name]"
              :type="p.type === 'secret' ? 'password' : 'text'"
              :inputmode="p.type === 'number' || p.type === 'port' ? 'numeric' : undefined"
              :autocomplete="p.type === 'secret' ? 'new-password' : 'off'"
              :placeholder="p.default || ''"
              :disabled="deployed"
              class="lh-input"
            />
            <span v-if="p.description" class="lh-subtitle">{{ p.description }}</span>
          </div>
        </form>

        <div v-if="planCompose" style="display: flex; flex-direction: column; gap: 0.35rem;">
          <div class="lh-subtitle">Rendered Compose Preview</div>
          <pre class="lh-code">{{ planCompose }}</pre>
          <div class="lh-subtitle">Generated secrets in this preview are not kept; fresh ones are generated when the stack is created.</div>
        </div>
        <div v-if="planConflict" class="lh-alert lh-alert-warn" role="alert">A stack named "{{ stackName.trim() }}" already exists. Choose another name.</div>

        <div v-if="deployed" class="lh-alert lh-alert-ok" role="status">
          Created stack "{{ deployedName }}". Open <router-link to="/stacks">Stacks</router-link> to review and run it.
        </div>
        <div v-if="err" class="lh-alert lh-alert-err" role="alert">{{ err }}</div>

        <div class="lh-actions" style="justify-content: flex-end;">
          <button type="button" class="lh-btn" :disabled="busy !== '' || deployed" @click="previewPlan">{{ busy === 'plan' ? 'Rendering…' : 'Preview Plan' }}</button>
          <button type="button" class="lh-btn lh-btn-primary" :disabled="busy !== '' || deployed" @click="deploy">{{ busy === 'deploy' ? 'Creating…' : 'Create Stack' }}</button>
        </div>
      </div>
    </div>

    <div v-if="importing" class="lh-modal-backdrop" @mousedown.self="closeImport">
      <div
        ref="importDialog"
        class="lh-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="catalog-import-title"
        tabindex="-1"
        @keydown.esc.stop="closeImport"
        @keydown="trapImportFocus"
      >
        <div class="lh-header">
          <h2 id="catalog-import-title" class="lh-title" style="font-size: 1.15rem;">Import templates</h2>
          <button type="button" class="lh-btn" :disabled="importBusy" @click="closeImport">Close</button>
        </div>
        <p class="lh-subtitle">Import Portainer v2 template JSON from a URL or paste it below. Existing slugs are skipped.</p>
        <div style="display: flex; flex-direction: column; gap: 0.25rem;">
          <label class="lh-subtitle" for="catalog-import-url">Template URL</label>
          <input id="catalog-import-url" v-model="importUrl" type="url" class="lh-input" placeholder="https://example.com/templates.json" autocomplete="off" />
        </div>
        <div style="display: flex; flex-direction: column; gap: 0.25rem;">
          <label class="lh-subtitle" for="catalog-import-payload">Or paste JSON</label>
          <textarea id="catalog-import-payload" v-model="importPayload" class="lh-input" rows="6" spellcheck="false" :disabled="!!importUrl.trim()"></textarea>
        </div>
        <div v-if="importErr" class="lh-alert lh-alert-err" role="alert">{{ importErr }}</div>
        <div class="lh-actions" style="justify-content: flex-end;">
          <button type="button" class="lh-btn lh-btn-primary" :disabled="importBusy || (!importUrl.trim() && !importPayload.trim())" @click="runImport">{{ importBusy ? 'Importing…' : 'Import' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, watch, onMounted, onUnmounted } from 'vue'
import { api } from '../_shared/api.js'
import { sharedState, showToast } from '../../utils/sharedState'
import { confirmDialog } from '../../components/ui/useConfirm.js'
import { useModalFocus } from '../supply/useModalFocus.js'
import { filterCatalogTemplates, extractCatalogCategories, parseParamsJSON, validateStackName, missingRequiredParams } from './catalogHelpers'

const templates = ref([])
const loading = ref(true)
const loadError = ref('')
const query = ref('')
const category = ref('')
const deleting = ref('')

const selected = ref(null)
const stackName = ref('')
const paramValues = ref({})
const planCompose = ref('')
const planConflict = ref(false)
const err = ref('')
const busy = ref('')
const deployed = ref(false)
const deployedName = ref('')
const deployDialog = ref(null)
let planSeq = 0

const importing = ref(false)
const importUrl = ref('')
const importPayload = ref('')
const importBusy = ref(false)
const importErr = ref('')
const importDialog = ref(null)

const isAdmin = computed(() => !!sharedState.currentUser?.is_admin)
const categories = computed(() => extractCatalogCategories(templates.value))
const filtered = computed(() => filterCatalogTemplates(templates.value, { category: category.value, query: query.value }))
const selectedParams = computed(() => parseParamsJSON(selected.value?.params_json))
const nameError = computed(() => (stackName.value.trim() ? validateStackName(stackName.value) : ''))

const { trapFocus: trapDeployFocus } = useModalFocus(computed(() => !!selected.value), deployDialog)
const { trapFocus: trapImportFocus } = useModalFocus(importing, importDialog)

let controller = null
async function loadTemplates() {
  controller?.abort()
  const mine = (controller = new AbortController())
  loading.value = true
  loadError.value = ''
  const res = await api('/api/catalog', { signal: mine.signal })
  if (mine !== controller) return
  loading.value = false
  if (res.ok) templates.value = res.data?.templates || []
  else loadError.value = res.error || 'Could not load the catalog.'
}

function selectTemplate(t) {
  selected.value = t
  stackName.value = t.slug
  planCompose.value = ''
  planConflict.value = false
  err.value = ''
  deployed.value = false
  deployedName.value = ''
  const vals = {}
  for (const p of parseParamsJSON(t.params_json)) vals[p.name] = ''
  paramValues.value = vals
}

function closeDeploy() {
  if (busy.value) return
  planSeq++
  selected.value = null
}

// Any edit invalidates the preview and a plan that is still in flight.
watch([stackName, paramValues], () => {
  planSeq++
  planCompose.value = ''
  planConflict.value = false
}, { deep: true })

function requestBody() {
  const params = {}
  for (const [k, v] of Object.entries(paramValues.value)) {
    if (String(v ?? '').trim()) params[k] = String(v)
  }
  return { stack_name: stackName.value.trim(), params }
}

function validateForm() {
  const nameProblem = validateStackName(stackName.value)
  if (nameProblem) return nameProblem
  const missing = missingRequiredParams(selectedParams.value, paramValues.value)
  if (missing.length) return `Fill in: ${missing.join(', ')}.`
  return ''
}

async function previewPlan() {
  if (busy.value || !selected.value) return
  err.value = validateForm()
  if (err.value) return
  const seq = ++planSeq
  busy.value = 'plan'
  const res = await api(`/api/catalog/${encodeURIComponent(selected.value.slug)}/plan`, { method: 'POST', body: requestBody() })
  busy.value = ''
  if (seq !== planSeq || !selected.value) return
  if (res.ok) {
    planCompose.value = res.data?.compose_content || ''
    planConflict.value = !!res.data?.name_conflict
  } else {
    err.value = res.error || 'Plan failed'
  }
}

async function deploy() {
  if (busy.value || deployed.value || !selected.value) return
  err.value = validateForm()
  if (err.value) return
  busy.value = 'deploy'
  const res = await api(`/api/catalog/${encodeURIComponent(selected.value.slug)}/deploy`, { method: 'POST', body: requestBody() })
  busy.value = ''
  if (res.ok) {
    deployed.value = true
    deployedName.value = res.data?.name || stackName.value.trim()
    showToast('Stack created', `"${deployedName.value}" was created from the catalog.`, 'success')
  } else {
    err.value = res.error || 'Deploy failed'
  }
}

async function deleteTemplate(t) {
  if (deleting.value) return
  const ok = await confirmDialog({
    title: 'Delete template?',
    message: `Delete the custom template "${t.name}"? Stacks already created from it are not affected.`,
    confirmText: 'Delete',
    variant: 'danger',
  })
  if (!ok) return
  deleting.value = t.slug
  const res = await api(`/api/admin/catalog/${encodeURIComponent(t.slug)}`, { method: 'DELETE' })
  deleting.value = ''
  if (res.ok) {
    templates.value = templates.value.filter((x) => x.slug !== t.slug)
    showToast('Template deleted', `"${t.name}" was removed.`, 'success')
  } else {
    showToast('Delete failed', res.error || 'Could not delete the template.', 'error')
  }
}

function openImport() {
  importUrl.value = ''
  importPayload.value = ''
  importErr.value = ''
  importing.value = true
}

function closeImport() {
  if (!importBusy.value) importing.value = false
}

async function runImport() {
  if (importBusy.value) return
  importBusy.value = true
  importErr.value = ''
  const url = importUrl.value.trim()
  const res = await api('/api/admin/catalog/import', { method: 'POST', body: url ? { url } : { payload: importPayload.value } })
  importBusy.value = false
  if (!res.ok) {
    importErr.value = res.error || 'Import failed'
    return
  }
  const n = res.data?.imported ?? 0
  showToast('Import finished', n ? `Imported ${n} template${n === 1 ? '' : 's'}.` : 'No new templates were imported (existing slugs are skipped).', n ? 'success' : 'warning')
  importing.value = false
  loadTemplates()
}

onMounted(loadTemplates)
onUnmounted(() => controller?.abort())
</script>
