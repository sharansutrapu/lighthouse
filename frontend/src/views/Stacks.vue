<template>
  <div class="page-container animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>
          Stack Studio
          <span class="badge badge-dim" style="font-size: 0.8rem; margin-left: 0.5rem; vertical-align: middle;">
            {{ stacks.length }} Stacks
          </span>
        </h1>
        <p class="subtitle">
          Interactive Docker Compose Studio: author, validate, deploy, and manage multi-container application stacks.
        </p>
      </div>
      <div class="header-actions" style="display: flex; gap: 0.75rem; align-items: center;">
        <div class="search-box glass" style="margin: 0; min-width: 220px;">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input type="text" v-model="searchQuery" aria-label="Search stacks" placeholder="Search stacks..." />
        </div>
        <button class="btn btn-secondary" @click="fetchStacks" :disabled="loading">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5" :class="{ spinning: loading }">
            <polyline points="23 4 23 10 17 10"></polyline>
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
          </svg>
          Refresh
        </button>
        <button v-if="canCreate" class="btn btn-primary" @click="openCreateModal">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
            <line x1="12" y1="5" x2="12" y2="19"></line>
            <line x1="5" y1="12" x2="19" y2="12"></line>
          </svg>
          New Stack
        </button>
      </div>
    </div>

    <!-- Active Stack Editor or List -->
    <div class="content-wrapper">
      <!-- Stacks Overview Cards / Table -->
      <div v-if="!selectedStack" class="stacks-list-container">
        <div v-if="loading && stacks.length === 0" class="loading-state" role="status" aria-label="Loading stacks">
          <div class="spinner"></div>
        </div>

        <div v-else-if="loadError && stacks.length === 0" class="empty-state-card glass-panel text-center" role="alert">
          <h3>Could not load stacks</h3>
          <p>{{ loadError }}</p>
          <button class="btn btn-secondary" style="margin-top: 1rem;" @click="fetchStacks">Retry</button>
        </div>

        <div v-else-if="filteredStacks.length > 0" class="stacks-grid">
          <div
            v-for="stk in filteredStacks"
            :key="stk.id"
            class="stack-card glass-panel"
            role="button"
            tabindex="0"
            :aria-label="`Open stack ${stk.name}`"
            @click="selectStack(stk)"
            @keydown.enter.self.prevent="selectStack(stk)"
            @keydown.space.self.prevent="selectStack(stk)"
          >
            <div class="stack-card-header">
              <div class="stack-card-title">
                <div class="stack-icon">
                  <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.5">
                    <polygon points="12 2 2 7 12 12 22 7 12 2"></polygon>
                    <polyline points="2 17 12 22 22 17"></polyline>
                    <polyline points="2 12 12 17 22 12"></polyline>
                  </svg>
                </div>
                <div>
                  <h3 class="stack-name">{{ stk.name }}</h3>
                  <span class="stack-updated">Updated {{ formatDate(stk.updated_at) }}</span>
                </div>
              </div>
              <div :class="['status-pill', stk.status]">
                <span class="pulse-dot"></span>
                {{ stk.status || 'draft' }}
              </div>
            </div>

            <div class="stack-card-preview">
              <pre class="yaml-preview"><code>{{ previewOf(stk) }}</code></pre>
            </div>

            <div class="stack-card-footer" @click.stop>
              <div class="footer-left">
                <span class="env-count-badge" v-if="stk.env_content">
                  <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.5">
                    <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
                  </svg>
                  .env configured
                </span>
                <span v-if="stk.service_count" class="stack-updated">{{ stk.running_count }}/{{ stk.service_count }} running</span>
              </div>
              <div class="footer-actions">
                <button
                  v-if="canDeploy"
                  class="action-btn success"
                  @click.stop="deployStack(stk)"
                  title="Deploy / Up"
                  :aria-label="`Deploy stack ${stk.name}`"
                  :disabled="!!actionInProgress"
                >
                  <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                    <polygon points="5 3 19 12 5 21 5 3"></polygon>
                  </svg>
                </button>
                <button
                  v-if="canStop"
                  class="action-btn warning"
                  @click.stop="stopStack(stk)"
                  title="Stop"
                  :aria-label="`Stop stack ${stk.name}`"
                  :disabled="!!actionInProgress"
                >
                  <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                    <rect x="6" y="6" width="12" height="12"></rect>
                  </svg>
                </button>
                <button
                  class="action-btn primary"
                  @click.stop="selectStack(stk)"
                  title="Open Editor"
                  :aria-label="`Open editor for ${stk.name}`"
                >
                  <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                    <path d="M12 20h9"></path>
                    <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"></path>
                  </svg>
                </button>
                <button
                  v-if="canDelete"
                  class="action-btn danger"
                  @click.stop="confirmDeleteStack(stk)"
                  title="Delete Stack"
                  :aria-label="`Delete stack ${stk.name}`"
                  :disabled="!!actionInProgress"
                >
                  <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                    <polyline points="3 6 5 6 21 6"></polyline>
                    <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                  </svg>
                </button>
              </div>
            </div>
          </div>
        </div>

        <div v-else-if="stacks.length > 0" class="empty-state-card glass-panel text-center">
          <h3>No matching stacks</h3>
          <p>No stack name matches "{{ searchQuery }}".</p>
        </div>

        <div v-else class="empty-state-card glass-panel text-center">
          <div class="empty-icon">
            <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="currentColor" stroke-width="1.5">
              <polygon points="12 2 2 7 12 12 22 7 12 2"></polygon>
              <polyline points="2 17 12 22 22 17"></polyline>
              <polyline points="2 12 12 17 22 12"></polyline>
            </svg>
          </div>
          <h3>No Stacks Created Yet</h3>
          <p>Compose multi-container applications visually or paste an existing docker-compose.yml file.</p>
          <button v-if="canCreate" class="btn btn-primary" style="margin-top: 1rem;" @click="openCreateModal">
            Create Your First Stack
          </button>
        </div>
      </div>

      <!-- In-Browser Stack Studio Editor Pane -->
      <div v-else class="stack-studio-editor animate-fade-in">
        <div class="editor-top-bar glass">
          <div class="bar-left">
            <button class="btn-icon" @click="closeEditor" title="Back to Stacks" aria-label="Back to Stacks">
              <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.5">
                <line x1="19" y1="12" x2="5" y2="12"></line>
                <polyline points="12 19 5 12 12 5"></polyline>
              </svg>
            </button>
            <div class="stack-header-info">
              <h2>{{ selectedStack.name }}</h2>
              <div :class="['status-pill mini', selectedStack.status]">
                <span class="pulse-dot"></span>
                {{ selectedStack.status || 'draft' }}
              </div>
              <span v-if="isDirty" class="unsaved-badge" role="status">{{ t('stacks.unsavedChanges') }}</span>
            </div>
          </div>

          <div class="bar-tabs" role="tablist">
            <button
              role="tab"
              :aria-selected="activeEditorTab === 'compose'"
              :class="['editor-tab', { active: activeEditorTab === 'compose' }]"
              @click="activeEditorTab = 'compose'"
            >
              docker-compose.yml
            </button>
            <button
              role="tab"
              :aria-selected="activeEditorTab === 'env'"
              :class="['editor-tab', { active: activeEditorTab === 'env' }]"
              @click="activeEditorTab = 'env'"
            >
              .env (Environment)
            </button>
          </div>

          <div class="bar-actions">
            <button
              class="btn btn-secondary"
              @click="validateCompose"
              :disabled="validating || saving || !!actionInProgress"
            >
              {{ validating ? t('stacks.validating') : t('stacks.validate') }}
            </button>
            <button
              v-if="canEdit"
              class="btn btn-secondary"
              @click="saveStack()"
              :disabled="saving || !isDirty || !!actionInProgress"
            >
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"></path>
                <polyline points="17 21 17 13 7 13 7 21"></polyline>
                <polyline points="7 3 7 8 15 8"></polyline>
              </svg>
              {{ saving ? 'Saving...' : 'Save' }}
            </button>
            <button
              v-if="canDeploy"
              class="btn btn-success"
              @click="deployStack(selectedStack)"
              :disabled="saving || !!actionInProgress"
            >
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                <polygon points="5 3 19 12 5 21 5 3"></polygon>
              </svg>
              {{ isDirty && canEdit ? t('stacks.saveAndDeploy') : 'Deploy Stack' }}
            </button>
            <button
              v-if="canStop"
              class="btn btn-warning"
              @click="stopStack(selectedStack)"
              :disabled="saving || !!actionInProgress"
            >
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                <rect x="6" y="6" width="12" height="12"></rect>
              </svg>
              Stop
            </button>
            <button
              v-if="canRestart"
              class="btn btn-secondary"
              @click="restartStack(selectedStack)"
              :disabled="saving || !!actionInProgress"
            >
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                <polyline points="23 4 23 10 17 10"></polyline>
                <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
              </svg>
              Restart
            </button>
            <button
              v-if="canDelete"
              class="btn btn-danger"
              @click="downStack(selectedStack)"
              :disabled="saving || !!actionInProgress"
            >
              <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
                <polyline points="3 6 5 6 21 6"></polyline>
                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
              </svg>
              Down
            </button>
          </div>
        </div>

        <div v-if="validation.message" :class="['validation-banner', validation.valid ? 'ok' : 'bad']" :role="validation.valid ? 'status' : 'alert'">
          <strong>{{ validation.valid ? t('stacks.validationPassed') : t('stacks.validationFailed') }}</strong>
          <pre v-if="!validation.valid">{{ validation.message }}</pre>
        </div>

        <div class="editor-body">
          <div v-show="activeEditorTab === 'compose'" class="code-editor-wrapper">
            <textarea
              v-model="selectedStack.compose_content"
              class="code-textarea"
              aria-label="docker-compose.yml"
              :readonly="!canEdit"
              placeholder="# Enter docker-compose.yml here...&#10;version: '3.8'&#10;services:&#10;  app:&#10;    image: nginx:alpine&#10;    ports:&#10;      - '8080:80'"
              spellcheck="false"
            ></textarea>
          </div>
          <div v-show="activeEditorTab === 'env'" class="code-editor-wrapper">
            <textarea
              v-model="selectedStack.env_content"
              class="code-textarea env-theme"
              aria-label=".env"
              :readonly="!canEdit"
              placeholder="# KEY=VALUE environment pairs&#10;PORT=3000&#10;NODE_ENV=production"
              spellcheck="false"
            ></textarea>
          </div>
        </div>
        <div class="stack-services" aria-label="Services">
          <h4>{{ t('stacks.servicesTitle') }}</h4>
          <p v-if="servicesLoading && stackContainers.length === 0" class="stack-updated">Loading...</p>
          <p v-else-if="stackContainers.length === 0" class="stack-updated">{{ t('stacks.noServices') }}</p>
          <ul v-else class="services-list">
            <li v-for="ctr in stackContainers" :key="ctr.id">
              <span :class="['status-pill mini', ctr.state === 'running' ? 'running' : 'stopped']">{{ ctr.state }}</span>
              <span class="service-name">{{ ctr.service || ctr.name }}</span>
              <span class="stack-updated">{{ ctr.name }} · {{ ctr.status }}</span>
            </li>
          </ul>
        </div>
        <FeatureSlot name="stack-detail" :context="{ stack: selectedStack }" />
      </div>
    </div>

    <!-- Create Stack Modal -->
    <div v-if="createModalOpen" class="modal-overlay" @click.self="closeCreateModal">
      <div ref="createRef" class="modal-content shadow-2xl stack-modal" role="dialog" aria-modal="true" aria-labelledby="stack-create-title">
        <div class="modal-header">
          <h3 id="stack-create-title">Create New Stack</h3>
          <button class="close-btn" aria-label="Close" @click="closeCreateModal">✕</button>
        </div>
        <form @submit.prevent="submitCreateStack">
        <div class="modal-body">
          <div class="form-group">
            <label for="stack-name">Stack Name *</label>
            <input
              id="stack-name"
              type="text"
              v-model="newStackName"
              placeholder="e.g. web-app, monitoring, redis-cluster"
              class="form-input"
              autocomplete="off"
              maxlength="64"
              required
            />
            <small v-if="createError" class="form-error" role="alert">{{ createError }}</small>
            <small v-else class="stack-updated">Lowercase letters, digits, "-" or "_"; max 64 characters.</small>
          </div>
          <div class="form-group">
            <label for="stack-compose">Template or Initial Compose File</label>
            <textarea
              id="stack-compose"
              v-model="newStackCompose"
              rows="10"
              class="form-input code-font"
              placeholder="services:&#10;  web:&#10;    image: nginx:alpine&#10;    ports:&#10;      - '80:80'"
            ></textarea>
          </div>
        </div>
        <div class="modal-actions">
          <button type="button" class="modal-btn cancel" :disabled="creating" @click="closeCreateModal">Cancel</button>
          <button type="submit" class="modal-btn confirm primary" :disabled="creating || !newStackName.trim()">
            {{ creating ? 'Creating...' : 'Create Stack' }}
          </button>
        </div>
        </form>
      </div>
    </div>

    <!-- Delete Stack Modal -->
    <div v-if="deleteTarget" class="modal-overlay" @click.self="closeDelete">
      <div ref="deleteRef" class="modal-content shadow-2xl stack-modal" role="dialog" aria-modal="true" aria-labelledby="stack-delete-title">
        <div class="modal-header">
          <h3 id="stack-delete-title">Delete Stack</h3>
          <button class="close-btn" aria-label="Close" :disabled="deleting" @click="closeDelete">✕</button>
        </div>
        <div class="modal-body">
          <p>Delete stack "{{ deleteTarget.name }}"? This removes the stack definition.</p>
          <label class="checkbox-label" style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
            <input type="checkbox" v-model="deleteAlsoDown" :disabled="deleting" />
            {{ t('stacks.deleteAlsoDown') }}
          </label>
        </div>
        <div class="modal-actions">
          <button class="modal-btn cancel" :disabled="deleting" @click="closeDelete">Cancel</button>
          <button class="modal-btn confirm error" :disabled="deleting" @click="executeDelete">
            {{ deleting ? 'Deleting...' : 'Delete' }}
          </button>
        </div>
      </div>
    </div>

    <!-- Live Execution / Deploy Console Modal -->
    <div v-if="executionModal.open" class="modal-overlay" @click.self="closeExecution">
      <div ref="executionRef" class="modal-content shadow-2xl console-modal" role="dialog" aria-modal="true" aria-labelledby="stack-exec-title">
        <div class="modal-header">
          <div class="console-title">
            <span class="status-indicator" :class="executionModal.status"></span>
            <h3 id="stack-exec-title">{{ executionModal.title }}</h3>
          </div>
          <button class="close-btn" aria-label="Close" @click="closeExecution">✕</button>
        </div>
        <div class="modal-body console-body">
          <pre class="terminal-output"><code>{{ executionModal.output }}</code></pre>
          <FeatureSlot name="stack-run-error" :context="{ explanation: executionModal.explanation }" />
        </div>
        <div class="modal-actions">
          <button class="modal-btn confirm primary" @click="closeExecution">Close</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, watch, onMounted, onUnmounted } from "vue";
import { onBeforeRouteLeave } from "vue-router";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { sharedState, showToast, userCanStop, userCanRestart } from "../utils/sharedState";
import { confirmDialog } from "../components/ui/useConfirm.js";
import { useModalA11y } from "../composables/useModalA11y";
import { t } from "../i18n/index.js";
import FeatureSlot from "../features/FeatureSlot.vue";

const STACK_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

const stacks = ref([]);
const loading = ref(false);
const loadError = ref("");
const saving = ref(false);
const validating = ref(false);
const validation = ref({ valid: false, message: "" });
const searchQuery = ref("");
const selectedStack = ref(null);
const savedContent = ref({ compose: "", env: "" });
const activeEditorTab = ref("compose");
const actionInProgress = ref(null);
const stackContainers = ref([]);
const servicesLoading = ref(false);

const createModalOpen = ref(false);
const creating = ref(false);
const createError = ref("");
const newStackName = ref("");
const newStackCompose = ref(`version: '3.8'
services:
  web:
    image: nginx:alpine
    ports:
      - "8080:80"
    restart: unless-stopped
`);

const deleteTarget = ref(null);
const deleteAlsoDown = ref(false);
const deleting = ref(false);

const executionModal = ref({
  open: false,
  title: "",
  output: "",
  status: "idle",
  explanation: null
});

const createRef = ref(null);
const deleteRef = ref(null);
const executionRef = ref(null);
let disposed = false;
let fetchSeq = 0;
let servicesSeq = 0;

// Each action mirrors the server-side permission checks (the backend remains
// the authority); controls the caller cannot use are hidden.
const currentUser = computed(() => sharedState.currentUser);
const isAdmin = computed(() => currentUser.value?.is_admin === true);
const canCreate = computed(() => isAdmin.value || currentUser.value?.can_create_deployments === true);
const canEdit = computed(() => isAdmin.value || currentUser.value?.can_edit_deployments === true);
const canDeploy = computed(() => canCreate.value);
const canDelete = computed(() => isAdmin.value || currentUser.value?.can_delete_deployments === true);
const canStop = computed(() => userCanStop(currentUser.value));
const canRestart = computed(() => userCanRestart(currentUser.value));

const isDirty = computed(() => {
  const stk = selectedStack.value;
  if (!stk) return false;
  return (stk.compose_content || "") !== savedContent.value.compose || (stk.env_content || "") !== savedContent.value.env;
});

const filteredStacks = computed(() => {
  if (!searchQuery.value) return stacks.value;
  const q = searchQuery.value.toLowerCase();
  return stacks.value.filter((s) => (s.name || "").toLowerCase().includes(q));
});

const formatDate = (d) => {
  const date = d ? new Date(d) : null;
  if (!date) return "just now";
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
};

const previewOf = (stk) => {
  const content = stk.compose_content || "";
  return content.length > 180 ? `${content.slice(0, 180)}…` : content;
};

const fetchStacks = async () => {
  const seq = ++fetchSeq;
  loading.value = true;
  try {
    const res = await apiFetch("/api/stacks");
    if (seq !== fetchSeq || disposed) return;
    if (res.ok) {
      const data = await res.json();
      if (seq !== fetchSeq || disposed) return;
      stacks.value = Array.isArray(data) ? data : [];
      loadError.value = "";
    } else {
      loadError.value = await getAPIError(res, `Failed to load stacks (HTTP ${res.status}).`);
    }
  } catch (err) {
    if (seq !== fetchSeq || disposed) return;
    loadError.value = "Failed to load stacks. The server could not be reached.";
  } finally {
    if (seq === fetchSeq) loading.value = false;
  }
};

// loadServices lists the live containers of the open stack (GET /api/stacks/:id).
const loadServices = async (id) => {
  const seq = ++servicesSeq;
  servicesLoading.value = true;
  try {
    const res = await apiFetch(`/api/stacks/${encodeURIComponent(id)}`);
    if (seq !== servicesSeq || disposed) return;
    if (res.ok) {
      const data = await res.json();
      if (seq !== servicesSeq || disposed) return;
      stackContainers.value = Array.isArray(data?.containers) ? data.containers : [];
    } else {
      stackContainers.value = [];
    }
  } catch {
    if (seq === servicesSeq) stackContainers.value = [];
  } finally {
    if (seq === servicesSeq) servicesLoading.value = false;
  }
};

const openCreateModal = () => {
  newStackName.value = "";
  createError.value = "";
  createModalOpen.value = true;
};

const closeCreateModal = () => {
  if (creating.value) return;
  createModalOpen.value = false;
};

const openEditor = (stk) => {
  selectedStack.value = { ...stk, compose_content: stk.compose_content || "", env_content: stk.env_content || "" };
  savedContent.value = { compose: selectedStack.value.compose_content, env: selectedStack.value.env_content };
  activeEditorTab.value = "compose";
  validation.value = { valid: false, message: "" };
  stackContainers.value = [];
  loadServices(stk.id);
};

const submitCreateStack = async () => {
  if (creating.value) return;
  const name = newStackName.value.trim().toLowerCase();
  if (!STACK_NAME_RE.test(name)) {
    createError.value = "Name must be 1-64 lowercase letters, digits, '-' or '_', starting with a letter or digit.";
    return;
  }
  createError.value = "";
  creating.value = true;
  try {
    const res = await apiFetch("/api/stacks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        compose_content: newStackCompose.value,
        env_content: ""
      })
    });
    if (res.ok) {
      const created = await res.json();
      createModalOpen.value = false;
      showToast("Stack created", `${created.name || name} was created.`, "success");
      await fetchStacks();
      openEditor(created);
    } else {
      createError.value = await getAPIError(res, res.statusText || "Failed to create stack.");
    }
  } catch (err) {
    createError.value = "Request failed. The server could not be reached.";
  } finally {
    creating.value = false;
  }
};

const selectStack = (stk) => {
  openEditor(stk);
};

const closeEditor = async () => {
  if (isDirty.value) {
    const discard = await confirmDialog({
      title: t("stacks.unsavedChanges"),
      message: "Discard your unsaved changes to this stack?",
      confirmText: "Discard",
      variant: "warning"
    });
    if (!discard) return;
  }
  selectedStack.value = null;
  stackContainers.value = [];
};

// saveStack persists the editor content; resolves true when it was saved.
const saveStack = async () => {
  const stk = selectedStack.value;
  if (!stk || saving.value || !canEdit.value) return false;
  saving.value = true;
  const sent = { compose: stk.compose_content || "", env: stk.env_content || "" };
  try {
    const res = await apiFetch(`/api/stacks/${encodeURIComponent(stk.id)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ compose_content: sent.compose, env_content: sent.env })
    });
    if (!res.ok) {
      showToast("Save failed", await getAPIError(res, "Failed saving stack."), "error");
      return false;
    }
    const updated = await res.json().catch(() => ({}));
    savedContent.value = sent;
    if (selectedStack.value?.id === stk.id) {
      selectedStack.value = { ...selectedStack.value, status: updated.status || selectedStack.value.status, updated_at: updated.updated_at || selectedStack.value.updated_at };
    }
    showToast("Stack saved", `${stk.name} was saved.`, "success");
    await fetchStacks();
    return true;
  } catch (err) {
    showToast("Save failed", "The server could not be reached.", "error");
    return false;
  } finally {
    saving.value = false;
  }
};

const validateCompose = async () => {
  const stk = selectedStack.value;
  if (!stk || validating.value) return;
  validating.value = true;
  validation.value = { valid: false, message: "" };
  try {
    const res = await apiFetch("/api/stacks/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ compose_content: stk.compose_content || "" })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.valid) {
      validation.value = { valid: true, message: data.message || t("stacks.validationPassed") };
    } else {
      validation.value = { valid: false, message: data.error || res.statusText || t("stacks.validationFailed") };
    }
  } catch (err) {
    validation.value = { valid: false, message: "The server could not be reached." };
  } finally {
    validating.value = false;
  }
};

const runAction = async (stk, action) => {
  if (actionInProgress.value) return;
  const editing = selectedStack.value?.id === stk.id;
  if (action === "deploy" && editing && isDirty.value && canEdit.value) {
    if (!(await saveStack())) return;
  }
  actionInProgress.value = stk.id;
  executionModal.value = {
    open: true,
    title: `Running docker compose ${action} on ${stk.name}...`,
    output: "Executing compose command on host...\n",
    status: "running",
    explanation: null
  };

  try {
    const res = await apiFetch(`/api/stacks/${encodeURIComponent(stk.id)}/${action}`, { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (disposed) return;
    if (res.ok) {
      executionModal.value.status = "success";
      executionModal.value.title = `Stack ${action.toUpperCase()} Succeeded`;
      executionModal.value.output = data.output || `docker compose ${action} completed successfully.`;
      if (editing && selectedStack.value) {
        selectedStack.value.status = data.status || selectedStack.value.status;
      }
    } else {
      executionModal.value.status = "error";
      executionModal.value.title = `Stack ${action.toUpperCase()} Failed`;
      let output = data.output || data.error || res.statusText || "Execution failed";
      if (data.approval_id) output += `\nApproval request #${data.approval_id} was created.`;
      executionModal.value.output = output;
      executionModal.value.explanation = data.explanation || null;
    }
    await fetchStacks();
    if (selectedStack.value?.id === stk.id) {
      const fresh = stacks.value.find((s) => s.id === stk.id);
      if (fresh) selectedStack.value.status = fresh.status;
      loadServices(stk.id);
    }
  } catch (err) {
    if (disposed) return;
    executionModal.value.status = "error";
    executionModal.value.title = `Action Failed`;
    executionModal.value.output = "The server could not be reached.";
  } finally {
    actionInProgress.value = null;
  }
};

const closeExecution = () => {
  executionModal.value.open = false;
};

const deployStack = (stk) => runAction(stk, "deploy");
const stopStack = (stk) => runAction(stk, "stop");
const restartStack = (stk) => runAction(stk, "restart");
const downStack = async (stk) => {
  const confirmed = await confirmDialog({
    title: "Take down stack",
    message: `Run docker compose down for "${stk.name}"? Its containers and networks are removed; volumes are kept.`,
    confirmText: "Take down",
    variant: "danger"
  });
  if (confirmed) runAction(stk, "down");
};

const confirmDeleteStack = (stk) => {
  deleteAlsoDown.value = false;
  deleteTarget.value = stk;
};

const closeDelete = () => {
  if (deleting.value) return;
  deleteTarget.value = null;
};

const executeDelete = async () => {
  const stk = deleteTarget.value;
  if (!stk || deleting.value) return;
  deleting.value = true;
  try {
    const query = deleteAlsoDown.value ? "?down=true" : "";
    const res = await apiFetch(`/api/stacks/${encodeURIComponent(stk.id)}${query}`, { method: "DELETE" });
    if (res.ok) {
      showToast("Stack deleted", `${stk.name} was deleted.`, "success");
      if (selectedStack.value?.id === stk.id) selectedStack.value = null;
      deleteTarget.value = null;
      await fetchStacks();
    } else {
      const data = await res.json().catch(() => ({}));
      showToast("Delete failed", data.output ? `${data.error || "Delete failed"}\n${data.output}` : data.error || "Failed to delete stack.", "error");
    }
  } catch (err) {
    showToast("Delete failed", "The server could not be reached.", "error");
  } finally {
    deleting.value = false;
  }
};

watch(
  () => [selectedStack.value?.compose_content, selectedStack.value?.env_content],
  () => {
    if (validation.value.message) validation.value = { valid: false, message: "" };
  }
);

const warnBeforeUnload = (event) => {
  if (!isDirty.value) return;
  event.preventDefault();
  event.returnValue = "";
};

onBeforeRouteLeave(async () => {
  if (!isDirty.value) return true;
  return confirmDialog({
    title: t("stacks.unsavedChanges"),
    message: "Leave this page and discard your unsaved changes?",
    confirmText: "Discard",
    variant: "warning"
  });
});

useModalA11y(createModalOpen, createRef, closeCreateModal);
useModalA11y(() => !!deleteTarget.value, deleteRef, closeDelete);
useModalA11y(() => executionModal.value.open, executionRef, closeExecution);

onMounted(() => {
  window.addEventListener("beforeunload", warnBeforeUnload);
  fetchStacks();
});

onUnmounted(() => {
  disposed = true;
  window.removeEventListener("beforeunload", warnBeforeUnload);
});
</script>

<style scoped>
.stacks-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
  gap: 1.25rem;
}

.stack-card {
  padding: 1.25rem;
  border-radius: 12px;
  background: var(--surface-bg, rgba(255, 255, 255, 0.04));
  border: 1px solid var(--border-color, rgba(255, 255, 255, 0.08));
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  cursor: pointer;
  transition: transform 0.15s ease, border-color 0.15s ease;
}

.stack-card:hover {
  transform: translateY(-2px);
  border-color: var(--primary, #3b82f6);
}

.stack-card-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 0.75rem;
}

.stack-card-title {
  display: flex;
  gap: 0.75rem;
  align-items: center;
}

.stack-icon {
  width: 40px;
  height: 40px;
  border-radius: 8px;
  background: rgba(59, 130, 246, 0.12);
  color: #3b82f6;
  display: flex;
  align-items: center;
  justify-content: center;
}

.stack-name {
  font-size: 1.05rem;
  font-weight: 600;
  margin: 0;
}

.stack-updated {
  font-size: 0.75rem;
  color: var(--text-muted, #94a3b8);
}

.stack-card-preview {
  margin: 0.75rem 0;
  background: rgba(0, 0, 0, 0.25);
  border-radius: 6px;
  padding: 0.5rem 0.75rem;
  overflow: hidden;
}

.yaml-preview {
  margin: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.75rem;
  color: #cbd5e1;
  white-space: pre-wrap;
  word-break: break-all;
}

.stack-card-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-top: 0.5rem;
  padding-top: 0.75rem;
  border-top: 1px solid rgba(255, 255, 255, 0.06);
}

.env-count-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  font-size: 0.75rem;
  color: #10b981;
}

.footer-actions {
  display: flex;
  gap: 0.4rem;
}

.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.2rem 0.6rem;
  border-radius: 9999px;
  font-size: 0.75rem;
  font-weight: 600;
  text-transform: uppercase;
  background: rgba(148, 163, 184, 0.15);
  color: #94a3b8;
}

.status-pill.deployed, .status-pill.running {
  background: rgba(16, 185, 129, 0.15);
  color: #10b981;
}

.status-pill.stopped {
  background: rgba(239, 68, 68, 0.15);
  color: #ef4444;
}

.pulse-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}

/* Studio Editor View */
.stack-studio-editor {
  display: flex;
  flex-direction: column;
  height: calc(100vh - 180px);
  background: var(--surface-bg, rgba(20, 24, 33, 0.85));
  border: 1px solid var(--border-color, rgba(255, 255, 255, 0.08));
  border-radius: 12px;
  overflow: hidden;
}

.editor-top-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0.75rem 1.25rem;
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}

.bar-left {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.btn-icon {
  background: transparent;
  border: none;
  color: var(--text-color, #e2e8f0);
  cursor: pointer;
  padding: 0.35rem;
  border-radius: 6px;
  display: flex;
  align-items: center;
}

.btn-icon:hover {
  background: rgba(255, 255, 255, 0.1);
}

.stack-header-info {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.stack-header-info h2 {
  font-size: 1.15rem;
  margin: 0;
}

.bar-tabs {
  display: flex;
  gap: 0.5rem;
  background: rgba(0, 0, 0, 0.3);
  padding: 0.25rem;
  border-radius: 8px;
}

.editor-tab {
  background: transparent;
  border: none;
  color: #94a3b8;
  padding: 0.4rem 0.9rem;
  font-size: 0.85rem;
  font-weight: 500;
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.15s ease;
}

.editor-tab.active {
  background: var(--primary, #3b82f6);
  color: white;
}

.bar-actions {
  display: flex;
  gap: 0.5rem;
}

.editor-body {
  flex: 1;
  position: relative;
  display: flex;
}

.code-editor-wrapper {
  width: 100%;
  height: 100%;
}

.code-textarea {
  width: 100%;
  height: 100%;
  background: #0d1117;
  color: #e6edf3;
  border: none;
  padding: 1.25rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.9rem;
  line-height: 1.6;
  resize: none;
  outline: none;
  tab-size: 2;
}

.code-textarea.env-theme {
  color: #58a6ff;
}

/* Modals */
.stack-modal {
  width: 550px;
  max-width: 90vw;
}

.console-modal {
  width: 750px;
  max-width: 95vw;
}

.console-body {
  background: #0d1117;
  padding: 1rem;
  border-radius: 8px;
  max-height: 400px;
  overflow-y: auto;
}

.terminal-output {
  margin: 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.85rem;
  color: #4ade80;
  white-space: pre-wrap;
}

.form-group {
  margin-bottom: 1rem;
}

.form-group label {
  display: block;
  font-size: 0.85rem;
  font-weight: 500;
  margin-bottom: 0.4rem;
  color: #cbd5e1;
}

.form-input {
  width: 100%;
  padding: 0.6rem 0.8rem;
  background: rgba(0, 0, 0, 0.3);
  border: 1px solid rgba(255, 255, 255, 0.15);
  border-radius: 6px;
  color: white;
  font-size: 0.9rem;
}

.form-input.code-font {
  font-family: ui-monospace, monospace;
  font-size: 0.8rem;
}

.form-error {
  display: block;
  margin-top: 0.35rem;
  color: #ef4444;
}

.status-pill.partial {
  background: rgba(245, 158, 11, 0.15);
  color: #f59e0b;
}

.status-pill.failed {
  background: rgba(239, 68, 68, 0.15);
  color: #ef4444;
}

.unsaved-badge {
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.15rem 0.5rem;
  border-radius: 9999px;
  background: rgba(245, 158, 11, 0.18);
  color: #f59e0b;
}

.validation-banner {
  padding: 0.6rem 1.25rem;
  font-size: 0.85rem;
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}

.validation-banner.ok {
  background: rgba(16, 185, 129, 0.12);
  color: #10b981;
}

.validation-banner.bad {
  background: rgba(239, 68, 68, 0.12);
  color: #ef4444;
}

.validation-banner pre {
  margin: 0.35rem 0 0;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 140px;
  overflow-y: auto;
  font-size: 0.8rem;
}

.stack-services {
  padding: 0.75rem 1.25rem;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
  max-height: 180px;
  overflow-y: auto;
}

.stack-services h4 {
  margin: 0 0 0.5rem;
  font-size: 0.85rem;
}

.services-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 0.4rem;
}

.services-list li {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  flex-wrap: wrap;
}

.service-name {
  font-weight: 600;
  font-size: 0.85rem;
}

.editor-top-bar {
  flex-wrap: wrap;
  gap: 0.75rem;
}

.bar-actions {
  flex-wrap: wrap;
}

.editor-body {
  min-height: 0;
}

@media (max-width: 720px) {
  .stack-studio-editor {
    height: auto;
    min-height: calc(100vh - 140px);
  }

  .code-textarea {
    min-height: 50vh;
  }

  .header-actions {
    flex-wrap: wrap;
  }
}
</style>
