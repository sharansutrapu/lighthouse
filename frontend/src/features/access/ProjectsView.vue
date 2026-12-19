<template>
  <div class="acc-page animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>
          Projects
          <span v-if="!loading && !error" class="badge badge-dim" style="font-size: 0.8rem; margin-left: 0.5rem; vertical-align: middle;">
            {{ plural(projects.length, 'project') }}
          </span>
        </h1>
        <p class="subtitle">
          The services you run, grouped from their Compose labels, with who owns them and where the runbook is. You only see
          the containers your account is allowed to see.
        </p>
      </div>
      <div class="acc-actions">
        <button class="acc-btn" :disabled="loading" @click="load">{{ loading ? 'Loading…' : 'Refresh' }}</button>
        <button v-if="isAdmin" class="acc-btn acc-btn-primary" @click="openCreate">New project</button>
      </div>
    </div>

    <div v-if="meta.partial" class="acc-banner" role="status">
      Some nodes did not answer ({{ meta.unavailable.join(', ') }}), so their containers are missing from these counts.
    </div>

    <div v-if="isAdmin && settings.loaded" class="acc-panel acc-setting">
      <label class="acc-check" for="project-guess-env">
        <input
          id="project-guess-env"
          type="checkbox"
          :checked="settings.envFromNameSuffix"
          :disabled="settings.busy"
          aria-describedby="project-guess-env-help"
          @change="toggleGuess($event.target.checked)"
        />
        Guess the environment from the container name
      </label>
      <p id="project-guess-env-help" class="acc-muted">
        When a container has no <code>lighthouse.env</code> label and no override, a name ending in <code>-prod</code>,
        <code>-staging</code> or <code>-dev</code> (also with <code>_</code> or <code>.</code>) sets its environment.
      </p>
      <p v-if="settings.error" class="acc-field-error" role="alert">{{ settings.error }}</p>
    </div>

    <div v-if="loading && !projects.length" class="acc-panel acc-state" role="status">
      <div class="acc-spinner"></div>
      Loading projects…
    </div>

    <div v-else-if="error" class="acc-panel acc-state" role="alert">
      <h3>Could not load projects</h3>
      <p>{{ error }}</p>
      <button class="acc-btn" style="margin-top: 0.75rem;" @click="load">Try again</button>
    </div>

    <template v-else>
      <div v-if="projects.length" class="acc-toolbar">
        <div style="flex: 1 1 240px; max-width: 360px;">
          <label for="project-search" class="acc-sr-only">Search projects</label>
          <input id="project-search" v-model="query" class="acc-input" type="search" placeholder="Search projects, teams, tiers…" autocomplete="off" />
        </div>
        <div class="acc-chips" role="group" aria-label="Filter by environment">
          <button class="acc-chip" type="button" :aria-pressed="envFilter === ''" @click="envFilter = ''">All environments</button>
          <button
            v-for="f in filters"
            :key="f.value"
            class="acc-chip"
            type="button"
            :aria-pressed="envFilter === f.value"
            @click="envFilter = envFilter === f.value ? '' : f.value"
          >
            {{ f.label }}
          </button>
        </div>
      </div>

      <div v-if="!projects.length" class="acc-panel acc-state">
        <h3>No projects yet</h3>
        <p v-if="isAdmin">
          Projects appear on their own as soon as containers carry a <code>com.docker.compose.project</code> or
          <code>lighthouse.project</code> label. You can also create one by hand.
        </p>
        <p v-else>No project has a container that your account can see. Ask an administrator if you expected one.</p>
      </div>

      <div v-else-if="!shown.length" class="acc-panel acc-state">
        <h3>No project matches</h3>
        <p>Try another search or clear the environment filter.</p>
      </div>

      <div v-else class="acc-grid">
        <article
          v-for="p in shown"
          :id="`project-${p.id}`"
          :key="p.id"
          class="acc-panel acc-project"
          :class="{ 'is-open': !!open[p.id] }"
        >
          <header class="acc-project-head">
            <div style="min-width: 0;">
              <h2 class="acc-project-name">
                {{ p.name }}
                <span v-if="p.tier" class="badge" :class="tierClass(p.tier)">{{ tierLabel(p.tier) }}</span>
                <span v-if="isAdmin && p.auto_discovered" class="badge badge-dim" title="Found from Compose labels. Edit it to make it your own.">auto-discovered</span>
              </h2>
              <p v-if="p.description" class="acc-dim" style="margin: 0.25rem 0 0;">{{ p.description }}</p>
            </div>
            <div v-if="isAdmin" class="acc-actions">
              <button class="acc-btn acc-btn-sm" :aria-label="`Edit project ${p.name}`" @click="openEdit(p)">Edit</button>
              <button class="acc-btn acc-btn-sm acc-btn-danger" :aria-label="`Delete project ${p.name}`" @click="askDelete(p)">Delete</button>
            </div>
          </header>

          <dl class="acc-meta">
            <div>
              <dt>Owner team</dt>
              <dd>{{ p.owner_team || 'Not set' }}</dd>
            </div>
            <div>
              <dt>Containers</dt>
              <dd>{{ countsSummary(p.counts) }}</dd>
            </div>
            <div v-if="isHub && p.nodes.length">
              <dt>Nodes</dt>
              <dd>{{ p.nodes.join(', ') }}</dd>
            </div>
          </dl>

          <div v-if="environmentCounts(p.environments).length" class="acc-chips" role="list" aria-label="Containers per environment">
            <span v-for="e in environmentCounts(p.environments)" :key="e.environment" class="acc-chip" :class="e.cls" role="listitem">
              {{ e.label }} <span class="acc-count">{{ e.count }}</span>
            </span>
          </div>

          <div class="acc-links">
            <a v-if="safeHttpUrl(p.runbook_url)" :href="safeHttpUrl(p.runbook_url)" class="acc-ext-link" target="_blank" rel="noopener noreferrer">Runbook ↗</a>
            <a v-if="safeHttpUrl(p.repo_url)" :href="safeHttpUrl(p.repo_url)" class="acc-ext-link" target="_blank" rel="noopener noreferrer">Repository ↗</a>
            <a v-if="safeHttpUrl(p.dashboard_url)" :href="safeHttpUrl(p.dashboard_url)" class="acc-ext-link" target="_blank" rel="noopener noreferrer">Dashboard ↗</a>
            <span v-if="!safeHttpUrl(p.runbook_url) && p.has_runbook" class="acc-muted">Runbook notes below</span>
            <span v-else-if="!safeHttpUrl(p.runbook_url)" class="acc-muted">No runbook yet</span>
          </div>

          <button class="acc-link-btn" type="button" :aria-expanded="!!open[p.id]" :aria-controls="`project-body-${p.id}`" @click="toggle(p)">
            {{ open[p.id] ? 'Hide containers' : 'Show containers' }}
          </button>

          <div v-if="open[p.id]" :id="`project-body-${p.id}`" class="acc-project-body">
            <p v-if="open[p.id].loading" class="acc-muted" role="status">Loading containers…</p>
            <div v-else-if="open[p.id].error" class="acc-banner acc-error" role="alert">
              {{ open[p.id].error }}
              <button class="acc-link-btn" type="button" @click="loadDetail(p)">Try again</button>
            </div>
            <template v-else-if="open[p.id].data">
              <details v-if="open[p.id].data.project.runbook_markdown" class="acc-runbook">
                <summary>Runbook notes</summary>
                <pre>{{ open[p.id].data.project.runbook_markdown }}</pre>
              </details>
              <p v-if="open[p.id].data.truncated" class="acc-muted">Only the first containers are listed here.</p>
              <p v-if="!open[p.id].data.containers.length" class="acc-muted">No container of this project is visible to you.</p>
              <section v-for="g in grouped(open[p.id].data)" :key="g.environment" class="acc-env-group">
                <h3>
                  <span class="acc-chip" :class="g.cls">{{ g.label }}</span>
                  <span class="acc-muted">{{ plural(g.containers.length, 'container') }}</span>
                </h3>
                <div class="acc-scroll">
                  <table class="acc-table acc-table-wide">
                    <thead>
                      <tr>
                        <th scope="col">Container</th>
                        <th scope="col">Image</th>
                        <th scope="col">State</th>
                        <th v-if="isHub" scope="col">Node</th>
                        <th scope="col">Owner</th>
                        <th v-if="isAdmin" scope="col"><span class="acc-sr-only">Actions</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="c in g.containers" :key="`${c.node_id}/${c.name}`">
                        <td><router-link :to="`/containers/${encodeURIComponent(c.id)}`">{{ c.name }}</router-link></td>
                        <td class="acc-mono">{{ c.image }}</td>
                        <td><span class="badge" :class="stateClass(c.state)">{{ c.state }}</span></td>
                        <td v-if="isHub">{{ c.node_id }}</td>
                        <td :title="sourceLabel(c.source)">{{ c.owner_team || '—' }}</td>
                        <td v-if="isAdmin">
                          <button class="acc-btn acc-btn-sm" :aria-label="`Change ownership of ${c.name}`" @click="assigning = { name: c.name, nodeId: assignmentNodeId(c.node_id, isHub) }">Assign</button>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </section>
            </template>
          </div>
        </article>
      </div>

      <p v-if="meta.unassigned > 0" class="acc-muted">
        {{ plural(meta.unassigned, 'visible container') }} {{ meta.unassigned === 1 ? 'does' : 'do' }} not belong to any project.
      </p>
    </template>

    <ProjectFormDialog v-if="formOpen" :project="editing" @close="formOpen = false" @saved="onSaved" />
    <AssignmentDialog v-if="assigning" :name="assigning.name" :node-id="assigning.nodeId" @close="assigning = null" @saved="onAssigned" />

    <AccessModal v-if="deleting" :title="`Delete ${deleting.name}?`" :busy="deleteBusy" @close="deleting = null">
      <p class="acc-dim">
        The project record and its manual assignments are removed. Containers are not touched, and the project will not be
        re-created automatically while it stays deleted.
      </p>
      <div v-if="deleteError" class="acc-banner acc-error" role="alert" style="margin-top: 0.75rem;">{{ deleteError }}</div>
      <div class="acc-modal-actions">
        <button class="acc-btn" :disabled="deleteBusy" @click="deleting = null">Cancel</button>
        <button class="acc-btn acc-btn-danger" :disabled="deleteBusy" @click="confirmDelete">{{ deleteBusy ? 'Deleting…' : 'Delete project' }}</button>
      </div>
    </AccessModal>
  </div>
</template>

<script setup>
import { ref, reactive, computed, watch, onMounted, nextTick } from 'vue';
import { useRoute } from 'vue-router';
import { api } from '../_shared/api.js';
import { plural } from '../_shared/format.js';
import { sharedState, showToast } from '../../utils/sharedState';
import AccessModal from './AccessModal.vue';
import ProjectFormDialog from './ProjectFormDialog.vue';
import AssignmentDialog from './AssignmentDialog.vue';
import {
  tierLabel,
  tierClass,
  stateClass,
  countsSummary,
  safeHttpUrl,
  filterProjects,
  environmentFilters,
  environmentCounts,
  groupByEnvironment,
  sourceLabel,
  assignmentNodeId,
} from './helpers.js';
import './access.css';

const route = useRoute();

const projects = ref([]);
const meta = reactive({ unassigned: 0, partial: false, unavailable: [] });
const loading = ref(true);
const error = ref('');
const query = ref('');
const envFilter = ref('');
const open = reactive({});
const formOpen = ref(false);
const editing = ref(null);
const assigning = ref(null);
const deleting = ref(null);
const deleteBusy = ref(false);
const deleteError = ref('');

const isAdmin = computed(() => !!sharedState.currentUser?.is_admin);
const isHub = computed(() => sharedState.deploymentMode === 'hub');
const filters = computed(() => environmentFilters(projects.value));
const shown = computed(() => filterProjects(projects.value, { query: query.value, environment: envFilter.value }));

const settings = reactive({ loaded: false, envFromNameSuffix: false, busy: false, error: '' });

const loadSettings = async () => {
  const res = await api('/api/admin/access/settings');
  if (!res.ok) return;
  settings.envFromNameSuffix = !!res.data?.env_from_name_suffix;
  settings.loaded = true;
};

// The checkbox follows the saved value, so a failed save puts it back.
const toggleGuess = async (value) => {
  settings.busy = true;
  settings.error = '';
  settings.envFromNameSuffix = value;
  const res = await api('/api/admin/access/settings', { method: 'PUT', body: { env_from_name_suffix: value } });
  settings.busy = false;
  if (!res.ok) {
    settings.envFromNameSuffix = !value;
    settings.error = res.error;
    return;
  }
  await load();
};

// The account may only be known after the page opened, so wait for it.
watch(isAdmin, (admin) => admin && !settings.loaded && loadSettings(), { immediate: true });

// If the chosen environment disappears after a refresh, show everything again.
watch(filters, (list) => {
  if (envFilter.value && !list.some((f) => f.value === envFilter.value)) envFilter.value = '';
});

const grouped = (data) => groupByEnvironment(data.containers);

const load = async () => {
  loading.value = true;
  error.value = '';
  const res = await api('/api/projects');
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    return;
  }
  projects.value = (res.data?.projects || []).map((p) => ({ ...p, nodes: p.nodes || [], environments: p.environments || {}, counts: p.counts || {} }));
  meta.unassigned = res.data?.unassigned || 0;
  meta.partial = !!res.data?.partial;
  meta.unavailable = res.data?.unavailable_nodes || [];
  // Details that were open are refreshed so they match the new counts.
  await Promise.all(projects.value.filter((p) => open[p.id]).map((p) => loadDetail(p)));
  for (const id of Object.keys(open)) {
    if (!projects.value.some((p) => String(p.id) === id)) {
      bumpDetail(Number(id));
      delete open[id];
    }
  }
};

// Each detail request gets a number, so a response that arrives after the card
// was closed (or refreshed again) is dropped instead of reopening it.
const detailSeq = new Map();
const bumpDetail = (id) => {
  const seq = (detailSeq.get(id) || 0) + 1;
  detailSeq.set(id, seq);
  return seq;
};

const loadDetail = async (p) => {
  const seq = bumpDetail(p.id);
  const previous = open[p.id]?.data ?? null;
  open[p.id] = { loading: !previous, error: '', data: previous };
  const res = await api(`/api/projects/${encodeURIComponent(p.id)}`);
  if (detailSeq.get(p.id) !== seq) return;
  open[p.id] = res.ok ? { loading: false, error: '', data: { ...res.data, containers: res.data?.containers || [] } } : { loading: false, error: res.error, data: null };
};

const toggle = (p) => {
  if (open[p.id]) {
    bumpDetail(p.id);
    delete open[p.id];
    return;
  }
  return loadDetail(p);
};

const openCreate = () => {
  editing.value = null;
  formOpen.value = true;
};

const openEdit = (p) => {
  editing.value = p;
  formOpen.value = true;
};

const onSaved = () => {
  formOpen.value = false;
  return load();
};

const onAssigned = () => {
  assigning.value = null;
  return load();
};

const confirmDelete = async () => {
  const target = deleting.value;
  if (!target || deleteBusy.value) return;
  deleteBusy.value = true;
  deleteError.value = '';
  const res = await api(`/api/projects/${encodeURIComponent(target.id)}`, { method: 'DELETE' });
  deleteBusy.value = false;
  if (!res.ok) {
    deleteError.value = res.error;
    return;
  }
  showToast('Project deleted', target.name, 'success');
  deleting.value = null;
  await load();
};

const askDelete = (p) => {
  deleteError.value = '';
  deleting.value = p;
};

// A link such as /projects?project=7 opens that project's containers.
const openFromQuery = async () => {
  const wanted = Number(route.query.project);
  const target = Number.isInteger(wanted) ? projects.value.find((p) => p.id === wanted) : null;
  if (!target) return;
  if (!open[target.id]) await loadDetail(target);
  await nextTick();
  document.getElementById(`project-${target.id}`)?.scrollIntoView({ block: 'start' });
};

onMounted(async () => {
  await load();
  await openFromQuery();
});
</script>

<style scoped>
.acc-setting {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
  padding: 0.75rem 1rem;
}
.acc-setting p {
  margin: 0 0 0 1.6rem;
}
.acc-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
  gap: 1rem;
  align-items: start;
}
.acc-project {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 0.75rem;
  min-width: 0;
}
.acc-project > * {
  max-width: 100%;
}
.acc-project.is-open {
  grid-column: 1 / -1;
}
.acc-project-head {
  align-self: stretch;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 0.75rem;
  flex-wrap: wrap;
}
.acc-project-name {
  margin: 0;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.5rem;
  overflow-wrap: anywhere;
}
.acc-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem 1.5rem;
  margin: 0;
}
.acc-meta dt {
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--text-mute);
}
.acc-meta dd {
  margin: 0.1rem 0 0;
  font-size: 0.85rem;
  color: var(--text-main);
}
.acc-links {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem 1rem;
  align-items: center;
}
.acc-project-body {
  align-self: stretch;
  min-width: 0;
  border-top: 1px solid var(--border);
  padding-top: 0.75rem;
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
}
.acc-project-body .badge {
  white-space: nowrap;
}
.acc-env-group {
  min-width: 0;
}
.acc-env-group h3 {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin: 0 0 0.35rem;
}
.acc-runbook summary {
  cursor: pointer;
  font-size: 0.82rem;
  font-weight: 700;
  color: var(--accent);
}
.acc-runbook pre {
  margin: 0.5rem 0 0;
  padding: 0.75rem;
  border-radius: var(--radius-sm);
  background: var(--bg-input);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.78rem;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  max-height: 20rem;
  overflow: auto;
}
</style>
