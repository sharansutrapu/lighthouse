<template>
  <div class="gitops-view animate-fade-in">
    <div class="view-header">
      <div class="title-group">
        <h1 class="page-title">Deployments & Stacks</h1>
        <p class="page-desc">
          Continuously deploy from Git repositories or deploy raw docker-compose stacks.
        </p>
      </div>
      <div class="header-actions">
        <button v-if="sharedState.currentUser?.is_admin || sharedState.currentUser?.can_create_deployments" class="page-btn primary" @click="openModal(null)">
          <svg viewBox="0 0 24 24" width="16" height="16" stroke="currentColor" stroke-width="2.5" fill="none">
            <line x1="12" y1="5" x2="12" y2="19"></line>
            <line x1="5" y1="12" x2="19" y2="12"></line>
          </svg>
          New Deployment
        </button>
      </div>
    </div>

    <div v-if="loading" class="empty-state" role="status">
      <span class="pulse-dot"></span> Loading deployments...
    </div>

    <div v-else-if="loadError && projects.length === 0" class="empty-state" role="alert">
      <h3>Could not load deployments</h3>
      <p>{{ loadError }}</p>
      <button class="page-btn primary" @click="loadProjects">Retry</button>
    </div>

    <div v-else-if="projects.length === 0" class="empty-state">
      <div class="empty-icon">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="64" height="64">
          <circle cx="12" cy="12" r="10"></circle>
          <line x1="12" y1="8" x2="12" y2="12"></line>
          <line x1="12" y1="16" x2="12.01" y2="16"></line>
        </svg>
      </div>
      <h3>No Deployments</h3>
      <p v-if="sharedState.currentUser?.is_admin || sharedState.currentUser?.can_create_deployments">Connect a Git repository or paste a compose file to deploy a stack.</p>
      <button v-if="sharedState.currentUser?.is_admin || sharedState.currentUser?.can_create_deployments" class="page-btn primary" @click="openModal(null)">Create Deployment</button>
    </div>

    <div v-else class="projects-grid">
      <article v-for="p in projects" :key="p.id" class="project-card shadow-lg">
        <div class="card-header">
          <h3>{{ p.name }}</h3>
          <span :class="['status-badge', p.status]">{{ p.status }}</span>
        </div>
        <div class="card-body">
          <div v-if="p.source_type === 'inline'" class="info-row">
            <span class="label">Source Type</span>
            <span class="value mono">Inline Compose Stack</span>
          </div>
          <template v-else>
            <div class="info-row">
              <span class="label">Repository</span>
              <span class="value mono">{{ p.repo_url }}</span>
            </div>
            <div class="info-row">
              <span class="label">Branch</span>
              <span class="value mono">{{ p.branch }}</span>
            </div>
            <div class="info-row">
              <span class="label">Compose File</span>
              <span class="value mono">{{ p.compose_path || 'docker-compose.yml' }}</span>
            </div>
          </template>
          
          <div class="info-row" v-if="p.last_commit">
            <span class="label">{{ p.source_type === 'inline' ? 'Hash Signature' : 'Last Commit' }}</span>
            <span class="value mono">{{ p.last_commit.substring(0, 7) }}</span>
          </div>
        </div>
        <div class="card-footer">
          <button v-if="sharedState.currentUser?.is_admin || sharedState.currentUser?.can_delete_deployments" class="page-btn cancel sm" :disabled="isActionLoading" @click="triggerDelete(p)">Remove</button>
          <button v-if="p.source_type === 'inline' && (sharedState.currentUser?.is_admin || sharedState.currentUser?.can_edit_deployments)" class="page-btn cancel sm" @click="openModal(p)">Edit</button>
          <button v-if="p.source_type !== 'inline' && (sharedState.currentUser?.is_admin || sharedState.currentUser?.can_edit_deployments)" class="page-btn cancel sm" :disabled="isActionLoading" @click="triggerSync(p.id)">Sync</button>
          <button class="page-btn primary sm" @click="viewLogs(p.id)">History</button>
        </div>
      </article>
    </div>

    <!-- Add/Edit Deployment Modal -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showModal" class="modal-overlay" @click.self="closeModal">
          <div ref="formRef" class="modal-content shadow-2xl" style="max-width: 650px;" role="dialog" aria-modal="true" aria-labelledby="gitops-form-title">
            <div class="modal-header">
              <h3 id="gitops-form-title">{{ form.id ? 'Edit Inline Stack' : 'Create Deployment' }}</h3>
            </div>
            <form @submit.prevent="submitProject" class="settings-form">
              
              <div class="input-group">
                <label for="gitops-name">Deployment Name</label>
                <input id="gitops-name" v-model="form.name" type="text" class="premium-input" placeholder="My App" required :disabled="form.id !== null" />
              </div>
              
              <div class="input-group" v-if="!form.id">
                <label for="gitops-source">Source Type</label>
                <select id="gitops-source" v-model="form.source_type" class="premium-input">
                  <option value="git">Git Repository</option>
                  <option value="inline">Inline Compose File</option>
                </select>
              </div>

              <template v-if="form.source_type === 'inline'">
                <div class="input-group">
                  <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
                    <label for="gitops-compose" style="margin: 0;">Compose YAML</label>
                    <div>
                      <input type="file" ref="fileInput" accept=".yml,.yaml" style="display: none" @change="handleFileUpload" />
                      <button type="button" class="page-btn primary sm" @click="fileInput?.click()">
                        Upload File
                      </button>
                    </div>
                  </div>
                  <textarea id="gitops-compose" v-model="form.compose_content" class="premium-input mono" rows="12" placeholder="services:&#10;  web:&#10;    image: nginx&#10;..." required></textarea>
                </div>
              </template>

              <template v-else>
                <div class="input-group">
                  <label for="gitops-repo">Git Repository URL</label>
                  <input id="gitops-repo" v-model="form.repo_url" type="text" class="premium-input" placeholder="https://github.com/user/repo.git" required />
                </div>
                <div class="input-group">
                  <label for="gitops-branch">Branch</label>
                  <input id="gitops-branch" v-model="form.branch" type="text" class="premium-input" placeholder="main" required />
                </div>
                <div class="input-group">
                  <label for="gitops-token">Auth Token (Optional)</label>
                  <input
                    id="gitops-token"
                    v-model="form.auth_token"
                    type="password"
                    class="premium-input"
                    autocomplete="new-password"
                    :disabled="form.clear_auth_token"
                    :placeholder="form.has_auth_token ? 'Token configured — leave blank to keep it' : 'For private repositories'"
                  />
                  <label v-if="form.id && form.has_auth_token" class="token-clear">
                    <input type="checkbox" v-model="form.clear_auth_token" />
                    Remove the stored token
                  </label>
                </div>
                <div class="input-group">
                  <label for="gitops-path">Compose File Path</label>
                  <input id="gitops-path" v-model="form.compose_path" type="text" class="premium-input" placeholder="docker-compose.yml" />
                </div>
              </template>

              <div class="modal-actions">
                <button type="button" class="modal-btn cancel" :disabled="submitting" @click="closeModal">Cancel</button>
                <button type="submit" class="modal-btn confirm" :disabled="submitting">
                  {{ submitting ? 'Deploying...' : (form.id ? 'Save & Redeploy' : 'Deploy') }}
                </button>
              </div>
            </form>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- History Modal -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showHistoryModal" class="modal-overlay" @click.self="showHistoryModal = false">
          <div ref="historyRef" class="modal-content shadow-2xl" style="max-width: 700px; max-height: 80vh; overflow-y: auto;" role="dialog" aria-modal="true" aria-labelledby="gitops-history-title">
            <div class="modal-header">
              <h3 id="gitops-history-title">Deployment History</h3>
            </div>
            <div v-if="historyLoading" class="empty-state" role="status">Loading...</div>
            <div v-else-if="historyError" class="empty-state" role="alert">{{ historyError }}</div>
            <div v-else-if="deployments.length === 0" class="empty-state">No deployments yet.</div>
            <div v-else class="history-list">
              <div v-for="d in deployments" :key="d.id" class="history-item">
                <div class="history-head">
                  <span :class="['status-badge', d.status]">{{ d.status }}</span>
                  <span class="mono">{{ (d.commit_sha || '').substring(0, 7) || '—' }}</span>
                  <span class="time">{{ formatTime(d.created_at) }}</span>
                </div>
                <pre class="history-logs mono">{{ d.logs }}</pre>
              </div>
            </div>
            <div class="modal-actions">
              <button type="button" class="modal-btn cancel" @click="showHistoryModal = false">Close</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>
    <!-- Unified Action Confirmation Modal -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showConfirm" class="modal-overlay" @click.self="showConfirm = false">
          <div ref="confirmRef" class="modal-content shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="gitops-confirm-title">
            <div class="modal-icon error">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24">
                <path stroke-linecap="round" stroke-linejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
              </svg>
            </div>
            <h3 id="gitops-confirm-title">Confirm Operation</h3>
            <p>Are you sure you want to <strong>remove</strong> {{ pendingProject?.name ? `"${pendingProject.name}"` : 'this deployment' }}? This action cannot be undone.</p>
            <div class="modal-actions" style="margin-top: 1.5rem">
              <button @click="showConfirm = false" class="modal-btn cancel">Cancel</button>
              <button @click="executeDelete" class="modal-btn confirm error">Confirm remove</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- Global Action Loader -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="isActionLoading" class="modal-overlay" style="z-index: 9999; background: rgba(0,0,0,0.6);">
          <div class="loader-content" style="display: flex; flex-direction: column; align-items: center; gap: 1rem;">
            <div class="spinner" style="width: 48px; height: 48px; border: 4px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin 1s linear infinite;"></div>
            <h3 style="color: white; margin: 0;">Processing Action...</h3>
          </div>
        </div>
      </Transition>
    </Teleport>
  </div>
</template>

<script setup>
// GitOps automations page: create/edit deployment projects (tracking a Git
// repo/branch or inline compose YAML), trigger manual syncs, and browse each
// project's deployment history/logs.
import { ref, computed, onMounted, onUnmounted } from 'vue';
import { apiFetch, getAPIError } from '../utils/apiFetch';
import { showToast, sharedState } from '../utils/sharedState';
import { useModalA11y } from '../composables/useModalA11y';

const projects = ref([]);
const loading = ref(true);
const loadError = ref('');
const showModal = ref(false);
const submitting = ref(false);
const showConfirm = ref(false);
const pendingProjectId = ref(null);
const pendingProject = computed(() => projects.value.find((p) => p.id === pendingProjectId.value) || null);
const isActionLoading = ref(false);
const formRef = ref(null);
const historyRef = ref(null);
const confirmRef = ref(null);
let pollTimer = null;
let disposed = false;
let loadSeq = 0;
let historySeq = 0;

const fileInput = ref(null);

const emptyForm = () => ({
  id: null,
  name: '',
  source_type: 'git',
  repo_url: '',
  branch: 'main',
  auth_token: '',
  has_auth_token: false,
  clear_auth_token: false,
  compose_path: 'docker-compose.yml',
  compose_content: ''
});

const form = ref(emptyForm());

const showHistoryModal = ref(false);
const historyLoading = ref(false);
const historyError = ref('');
const deployments = ref([]);

const formatTime = (value) => {
  const d = value ? new Date(value) : null;
  return d && !Number.isNaN(d.getTime()) ? d.toLocaleString() : '—';
};

// loadProjects fetches the list of configured GitOps projects.
const loadProjects = async () => {
  const seq = ++loadSeq;
  try {
    const res = await apiFetch('/api/gitops/projects');
    if (seq !== loadSeq || disposed) return;
    if (res.ok) {
      const data = await res.json();
      if (seq !== loadSeq || disposed) return;
      projects.value = Array.isArray(data) ? data : [];
      loadError.value = '';
    } else {
      loadError.value = await getAPIError(res, `Failed to load deployments (HTTP ${res.status}).`);
    }
  } catch (e) {
    if (seq !== loadSeq || disposed) return;
    loadError.value = 'Failed to load deployments. The server could not be reached.';
  } finally {
    if (seq === loadSeq) loading.value = false;
  }
};

// openModal opens the create/edit form, pre-filled if editing an existing
// project. The token itself is never sent back from the API; the server only
// reports has_auth_token, so a blank field means "keep the stored token".
const openModal = (project) => {
  if (project) {
    form.value = {
      ...emptyForm(),
      id: project.id,
      name: project.name,
      source_type: project.source_type || 'git',
      repo_url: project.repo_url,
      branch: project.branch,
      has_auth_token: !!project.has_auth_token,
      compose_path: project.compose_path || 'docker-compose.yml',
      compose_content: project.compose_content || ''
    };
  } else {
    form.value = emptyForm();
  }
  showModal.value = true;
};

const closeModal = () => {
  if (submitting.value) return;
  showModal.value = false;
};

// handleFileUpload reads a locally selected docker-compose.yml file into the
// inline-compose textarea.
const handleFileUpload = (event) => {
  const file = event.target.files[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onload = (e) => {
    form.value.compose_content = e.target.result;
    showToast('Success', 'File loaded successfully', 'success');
  };
  reader.onerror = () => {
    showToast('Error', 'Failed to read file', 'error');
  };
  reader.readAsText(file);
  event.target.value = '';
};

// submitProject creates a new project or updates an existing one, depending
// on whether form.id is set.
const submitProject = async () => {
  if (submitting.value) return;
  submitting.value = true;
  try {
    const editing = !!form.value.id;
    const res = await apiFetch(editing ? `/api/gitops/projects/${encodeURIComponent(form.value.id)}` : '/api/gitops/projects', {
      method: editing ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(form.value)
    });

    if (res.ok) {
      showToast('Success', editing ? 'Deployment updated' : 'Deployment created', 'success');
      showModal.value = false;
      await loadProjects();
    } else {
      showToast('Error', await getAPIError(res, 'Failed to save deployment'), 'error');
    }
  } catch (e) {
    showToast('Error', 'Failed to save deployment. The server could not be reached.', 'error');
  } finally {
    submitting.value = false;
  }
};

// triggerDelete opens the delete-confirmation modal for a project.
const triggerDelete = (project) => {
  pendingProjectId.value = project.id;
  showConfirm.value = true;
};

// triggerSync forces an immediate redeploy of one project.
const triggerSync = async (id) => {
  if (isActionLoading.value) return;
  isActionLoading.value = true;
  try {
    const res = await apiFetch(`/api/gitops/projects/${encodeURIComponent(id)}/sync`, { method: 'POST' });
    if (res.ok) {
      showToast('Success', 'Sync triggered', 'success');
      await loadProjects();
    } else {
      showToast('Error', await getAPIError(res, 'Failed to trigger sync'), 'error');
    }
  } catch (e) {
    showToast('Error', 'Failed to trigger sync. The server could not be reached.', 'error');
  } finally {
    isActionLoading.value = false;
  }
};

// executeDelete runs the confirmed project deletion.
const executeDelete = async () => {
  const id = pendingProjectId.value;
  if (id == null || isActionLoading.value) return;
  showConfirm.value = false;
  isActionLoading.value = true;
  try {
    const res = await apiFetch(`/api/gitops/projects/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res.ok) {
      showToast('Success', 'Deployment removed', 'success');
      await loadProjects();
    } else {
      showToast('Error', await getAPIError(res, 'Failed to delete deployment'), 'error');
    }
  } catch (e) {
    showToast('Error', 'Failed to delete deployment. The server could not be reached.', 'error');
  } finally {
    isActionLoading.value = false;
    pendingProjectId.value = null;
  }
};

// viewLogs opens the deployment-history modal for a project.
const viewLogs = async (id) => {
  const seq = ++historySeq;
  showHistoryModal.value = true;
  historyLoading.value = true;
  historyError.value = '';
  deployments.value = [];
  try {
    const res = await apiFetch(`/api/gitops/projects/${encodeURIComponent(id)}/deployments`);
    if (seq !== historySeq || disposed) return;
    if (res.ok) {
      const data = await res.json();
      if (seq !== historySeq || disposed) return;
      deployments.value = Array.isArray(data) ? data : [];
    } else {
      historyError.value = await getAPIError(res, 'Failed to load deployment history.');
    }
  } catch (e) {
    if (seq !== historySeq || disposed) return;
    historyError.value = 'Failed to load deployment history. The server could not be reached.';
  } finally {
    if (seq === historySeq) historyLoading.value = false;
  }
};

useModalA11y(showModal, formRef, closeModal);
useModalA11y(showHistoryModal, historyRef, () => { showHistoryModal.value = false; });
useModalA11y(showConfirm, confirmRef, () => { showConfirm.value = false; });

onMounted(() => {
  loadProjects();
  pollTimer = setInterval(loadProjects, 30000);
});

onUnmounted(() => {
  disposed = true;
  if (pollTimer) clearInterval(pollTimer);
});
</script>

<style scoped>
.gitops-view { padding: 0; }
.view-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  margin-bottom: 2rem;
}
.projects-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 1.5rem;
}
.project-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 1.25rem;
}
.card-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 1rem;
}
.card-header h3 { margin: 0; font-weight: 800; font-size: 1.1rem; }
.status-badge {
  padding: 0.2rem 0.6rem;
  border-radius: 20px;
  font-size: 0.75rem;
  font-weight: 800;
  text-transform: uppercase;
}
.status-badge.synced { background: rgba(var(--success-rgb), 0.2); color: var(--success); }
.status-badge.pending { background: rgba(var(--warning-rgb), 0.2); color: var(--warning); }
.status-badge.failed { background: rgba(var(--error-rgb), 0.2); color: var(--error); }
.status-badge.success { background: rgba(var(--success-rgb), 0.2); color: var(--success); }

.card-body {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
  margin-bottom: 1.5rem;
}
.info-row {
  display: flex;
  flex-direction: column;
}
.info-row .label { font-size: 0.75rem; color: var(--text-mute); font-weight: 600; text-transform: uppercase; }
.info-row .value { font-size: 0.85rem; color: var(--text-main); }
.card-footer {
  display: flex;
  gap: 0.75rem;
  justify-content: flex-end;
}
.history-item {
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem;
  margin-bottom: 1rem;
}
.history-head {
  display: flex;
  gap: 1rem;
  align-items: center;
  margin-bottom: 0.75rem;
}
.history-head .time { color: var(--text-mute); font-size: 0.8rem; }
.history-logs {
  background: var(--bg-main);
  padding: 0.75rem;
  border-radius: 4px;
  font-size: 0.75rem;
  max-height: 200px;
  overflow-y: auto;
  white-space: pre-wrap;
  color: var(--text-mute);
}
.token-clear {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin-top: 0.5rem;
  font-size: 0.8rem;
  color: var(--text-mute);
  cursor: pointer;
}

@media (max-width: 640px) {
  .view-header {
    flex-direction: column;
    align-items: flex-start;
    gap: 1rem;
  }
  .card-footer {
    flex-direction: column;
  }
  .card-footer .page-btn {
    width: 100%;
  }
  .history-head {
    flex-direction: column;
    align-items: flex-start;
    gap: 0.5rem;
  }
}
</style>
