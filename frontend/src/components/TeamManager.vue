<template>
  <div class="team-manager">
    <div v-if="loadError" class="team-error" role="alert">
      <span>{{ loadError }}</span>
      <button type="button" class="btn-secondary" @click="fetchTeams">Retry</button>
    </div>
    <div class="premium-table-container" :aria-busy="loading ? 'true' : 'false'">
      <table class="premium-table admin-table">
        <thead>
          <tr>
            <th>Team Name</th>
            <th>Description</th>
            <th>Allowed Containers</th>
            <th class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody v-if="teams.length > 0">
          <tr v-for="team in teams" :key="team.id">
            <td data-label="Team Name">
              <div class="user-cell">
                <div class="user-info">
                  <span class="user-name">{{ team.name }}</span>
                </div>
              </div>
            </td>
            <td data-label="Description">
              {{ team.description || 'N/A' }}
            </td>
            <td data-label="Allowed Containers">
              <code class="tag">{{ team.allowed_containers }}</code>
            </td>
            <td class="text-right" data-label="Actions">
              <div class="action-group justify-end">
                <button type="button" @click="openEditModal(team)" class="icon-btn" data-tooltip="Edit Team" :aria-label="`Edit team ${team.name}`">
                  <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="3" aria-hidden="true">
                    <path d="M12 20h9"></path>
                    <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"></path>
                  </svg>
                </button>
                <button type="button" @click="openDeleteConfirm(team)" class="icon-btn stop" data-tooltip="Delete Team" :aria-label="`Delete team ${team.name}`">
                  <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="3" aria-hidden="true">
                    <polyline points="3 6 5 6 21 6"></polyline>
                    <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                  </svg>
                </button>
              </div>
            </td>
          </tr>
        </tbody>
        <tbody v-else>
          <tr>
            <td colspan="4">
              <div class="empty-state-wrapper">
                <div v-if="loading" class="empty-state-content" role="status">
                  <p class="empty-text">Loading teams...</p>
                </div>
                <div v-else class="empty-state-content">
                  <h4 class="empty-title">No Teams</h4>
                  <p class="empty-text">Create a team to manage container access for groups of users.</p>
                </div>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- CREATE/EDIT MODAL -->
    <Teleport to="body">
      <Transition name="modal-bounce">
        <div v-if="showModal" class="modal-overlay" role="presentation" @keydown="editModalA11y.onKeydown">
          <form
            ref="editDialogRef"
            class="modal-card wide-modal glass shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="team-modal-title"
            tabindex="-1"
            novalidate
            @submit.prevent="saveTeam"
          >
            <div class="modal-card-header">
              <div class="header-content">
                <div>
                  <h3 id="team-modal-title" class="modal-title">{{ isEditing ? "Edit Team" : "New Team" }}</h3>
                  <p class="modal-subtitle">Configure team details and container access patterns</p>
                </div>
              </div>
              <button type="button" class="close-btn" @click="closeModal" aria-label="Close">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
                  <line x1="18" y1="6" x2="6" y2="18"></line>
                  <line x1="6" y1="6" x2="18" y2="18"></line>
                </svg>
              </button>
            </div>
            <div class="modal-card-body">
              <div class="form-grid">
                <div class="input-group">
                  <label class="label-caps" for="team-name">Team Name</label>
                  <input id="team-name" type="text" v-model="activeTeam.name" class="premium-input" placeholder="e.g. Developers" maxlength="100" required :aria-invalid="formError && !activeTeam.name.trim() ? 'true' : 'false'" />
                </div>
                <div class="input-group">
                  <label class="label-caps" for="team-description">Description</label>
                  <input id="team-description" type="text" v-model="activeTeam.description" class="premium-input" placeholder="Optional description" />
                </div>
              </div>

                <div class="input-group mt-4">
                  <label class="label-caps" for="team-role">Assign Role Template</label>
                  <select id="team-role" v-model="activeTeam.role_template_id" class="premium-input">
                    <option value="">No Role Template</option>
                    <option v-for="role in roleTemplates" :key="role.id" :value="role.id">
                      {{ role.name }}
                    </option>
                  </select>
                </div>

                <div class="perm-section mt-4">
                  <label class="label-caps" for="team-containers">Container Visibility</label>
                  <div class="pattern-input-wrap mt-2">
                    <input
                      id="team-containers"
                      type="text"
                      v-model="activeTeam.allowed_containers"
                      class="premium-input"
                      placeholder="e.g. api-*, prod-web, ^front.*"
                      autocomplete="off"
                    />
                  </div>
                  <p class="hint-text mt-2 mb-2">Use comma-separated names, wildcards (*), or regex. Use .* for full access.</p>
                  
                  <div v-if="runningContainers.length > 0" class="container-suggestions">
                    <span class="suggestion-label">Active Containers:</span>
                    <button 
                      v-for="c in runningContainers" 
                      :key="c.id"
                      class="suggestion-pill"
                      @click="appendContainer(c.name)"
                      type="button"
                    >
                      + {{ c.name }}
                    </button>
                  </div>
                </div>

                <div class="perm-section perm-section-compact">
                  <span class="label-caps">Action Rights</span>
                  
                  <div v-for="mod in permissionModules" :key="mod.name" class="perm-module mt-3">
                    <h4 class="module-title">{{ mod.name }}</h4>
                    <div class="modern-rights-grid">
                      <label
                        v-for="action in mod.actions"
                        :key="action.field"
                        class="right-card"
                        :class="{ checked: activeTeam[action.field] }"
                      >
                        <input
                          type="checkbox"
                          v-model="activeTeam[action.field]"
                        />
                        <div class="right-card-content">
                          <div class="custom-check">
                            <svg v-if="activeTeam[action.field]" viewBox="0 0 24 24" width="12" height="12" stroke="currentColor" stroke-width="3" fill="none" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>
                          </div>
                          <span class="right-label">{{ action.label }}</span>
                        </div>
                      </label>
                    </div>
                  </div>
                </div>

                <div class="perm-section mt-4">
                  <span class="label-caps">Alert Destinations (Team specific)</span>
                  <p class="hint-text mb-3">Alerts for containers matching the above visibility will be sent to these destinations in addition to the global admin alerts. Saved webhook URLs are never shown again; leave a field blank to keep the stored one.</p>
                  <div class="form-grid">
                    <div class="input-group">
                      <label class="label-caps" for="team-email">Email Address</label>
                      <input id="team-email" type="email" v-model="activeTeam.alerts_email_address" class="premium-input" placeholder="team@example.com" />
                    </div>
                    <div v-for="hook in webhookFields" :key="hook.field" class="input-group">
                      <label class="label-caps" :for="`team-${hook.field}`">{{ hook.label }}</label>
                      <input
                        :id="`team-${hook.field}`"
                        type="url"
                        v-model="activeTeam[hook.field]"
                        class="premium-input"
                        :placeholder="activeTeam[`has_${hook.field}`] && !activeTeam[`clear_${hook.field}`] ? 'Configured — leave blank to keep' : hook.placeholder"
                        :disabled="!!activeTeam[`clear_${hook.field}`]"
                        autocomplete="off"
                      />
                      <label v-if="activeTeam[`has_${hook.field}`]" class="clear-hook">
                        <input type="checkbox" v-model="activeTeam[`clear_${hook.field}`]" />
                        <span>Remove the saved URL</span>
                      </label>
                    </div>
                  </div>
                </div>
            </div>

            <div class="modal-card-footer">
              <p v-if="formError" class="form-error" role="alert">{{ formError }}</p>
              <button type="button" @click="closeModal" class="btn-secondary" :disabled="saving">Cancel</button>
              <button type="submit" class="btn-primary" :disabled="saving">
                {{ saving ? "Saving..." : isEditing ? "Save Changes" : "Create Team" }}
              </button>
            </div>
          </form>
        </div>
      </Transition>
    </Teleport>

    <!-- DELETE CONFIRMATION -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showDeleteModal" class="modal-overlay" role="presentation" @click.self="closeDeleteModal" @keydown="deleteModalA11y.onKeydown">
          <div ref="deleteDialogRef" class="modal-content shadow-2xl" role="alertdialog" aria-modal="true" aria-labelledby="team-delete-title" aria-describedby="team-delete-desc" tabindex="-1">
            <div class="modal-icon error">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24" aria-hidden="true">
                <path stroke-linecap="round" stroke-linejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
              </svg>
            </div>
            <h3 id="team-delete-title">Delete Team?</h3>
            <p id="team-delete-desc">Permanently remove <strong>{{ teamToDelete?.name }}</strong>? Users in this team will lose the team's inherited permissions.</p>
            <div class="modal-actions" style="margin-top: 1.5rem">
              <button type="button" @click="closeDeleteModal" class="modal-btn cancel" :disabled="deleting">Cancel</button>
              <button type="button" @click="confirmDelete" class="modal-btn confirm error" :disabled="deleting">
                {{ deleting ? "Deleting..." : "Delete Team" }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>
  </div>
</template>

<script setup>
// Team CRUD panel: create/edit/delete teams, their permission grants,
// container-visibility pattern, and alert routing (webhooks/email). The API
// never returns saved webhook URLs, only has_<field> flags: a blank field
// keeps the stored value, a new URL replaces it, and clear_<field> removes it.
import { ref, onMounted, onUnmounted } from "vue";
import { showToast } from "../utils/sharedState";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { useModalA11y } from "./ui/useModalA11y.js";

// The parent still passes the session token; requests authenticate through
// apiFetch, which always uses the freshest one.
defineProps({
  token: String,
});

const emit = defineEmits(["update-count"]);

const teams = ref([]);
const loading = ref(false);
const loadError = ref("");
const showModal = ref(false);
const showDeleteModal = ref(false);
const isEditing = ref(false);
const saving = ref(false);
const deleting = ref(false);
const formError = ref("");
const editDialogRef = ref(null);
const deleteDialogRef = ref(null);
let unmounted = false;
let teamsSequence = 0;

const webhookFields = [
  { field: "slack_webhook_url", label: "Slack Webhook URL", placeholder: "https://hooks.slack.com/services/..." },
  { field: "msteams_webhook_url", label: "MS Teams Webhook URL", placeholder: "https://outlook.office.com/webhook/..." },
  { field: "gchat_webhook_url", label: "Google Chat Webhook URL", placeholder: "https://chat.googleapis.com/v1/spaces/..." },
  { field: "generic_webhook_url", label: "Generic Webhook URL", placeholder: "https://api.example.com/webhook" },
];

const defaultTeam = { 
  name: "", 
  description: "", 
  allowed_containers: ".*",
  role_template_id: "",
  can_start: false,
  can_stop: false,
  can_restart: false,
  can_delete: false,
  can_shell: false,
  can_view_system_health: false,
  can_run_scans: false,
  can_create_deployments: false,
  can_edit_deployments: false,
  can_delete_deployments: false,
  alerts_email_address: "",
  slack_webhook_url: "",
  msteams_webhook_url: "",
  gchat_webhook_url: "",
  generic_webhook_url: ""
};
const activeTeam = ref({ ...defaultTeam });
const teamToDelete = ref(null);

// fetchTeams loads the team list; a newer call supersedes an older one still in flight.
const fetchTeams = async () => {
  const seq = ++teamsSequence;
  loading.value = true;
  loadError.value = "";
  try {
    const res = await apiFetch("/api/admin/teams");
    if (seq !== teamsSequence || unmounted) return;
    if (res.ok) {
      const data = await res.json();
      teams.value = Array.isArray(data) ? data : [];
      emit("update-count", teams.value.length);
    } else {
      loadError.value = await getAPIError(res, `Could not load teams (HTTP ${res.status}).`);
    }
  } catch {
    if (seq === teamsSequence && !unmounted) loadError.value = "Could not reach the server to load teams.";
  } finally {
    if (seq === teamsSequence) loading.value = false;
  }
};

// fetchRoleTemplates loads the available permission presets for the
// "apply a role template" dropdown.
const roleTemplates = ref([]);
const fetchRoleTemplates = async () => {
  try {
    const res = await apiFetch("/api/admin/role_templates");
    if (res.ok && !unmounted) {
      const data = await res.json();
      roleTemplates.value = Array.isArray(data) ? data : [];
    }
  } catch {
    // The dropdown simply stays empty; team editing still works.
  }
};

// fetchContainers loads currently-running containers, used to suggest names
// for the allowed_containers pattern builder.
const runningContainers = ref([]);
const fetchContainers = async () => {
  try {
    const res = await apiFetch("/api/containers");
    if (res.ok && !unmounted) {
      const data = await res.json();
      runningContainers.value = Array.isArray(data) ? data.filter(c => c.state === 'running') : [];
    }
  } catch {
    // Suggestions are optional.
  }
};

// appendContainer adds one container name to the allowed_containers pattern,
// replacing the default match-all (".*") or de-duplicating against existing entries.
const appendContainer = (name) => {
  let current = activeTeam.value.allowed_containers || "";
  if (current === ".*" || current === "") {
    activeTeam.value.allowed_containers = name;
  } else {
    // avoid duplicates
    const parts = current.split(",").map(p => p.trim());
    if (!parts.includes(name)) {
      activeTeam.value.allowed_containers = current + ", " + name;
    }
  }
};

const permissionModules = [
  {
    name: "Containers",
    actions: [
      { label: "Start Container", field: "can_start" },
      { label: "Stop Container", field: "can_stop" },
      { label: "Restart Container", field: "can_restart" },
      { label: "Delete Container", field: "can_delete" },
      { label: "Terminal Access", field: "can_shell" }
    ]
  },
  {
    name: "System Health",
    actions: [
      { label: "View System Health", field: "can_view_system_health" }
    ]
  },
  {
    name: "Vulnerability Scans",
    actions: [
      { label: "Run Scans", field: "can_run_scans" }
    ]
  },
  {
    name: "Deployments & Stacks",
    actions: [
      { label: "Create Deployment", field: "can_create_deployments" },
      { label: "Edit Inline", field: "can_edit_deployments" },
      { label: "Delete Deployment", field: "can_delete_deployments" }
    ]
  }
];

// openCreateModal opens the form pre-filled with defaults for a new team.
const openCreateModal = () => {
  isEditing.value = false;
  formError.value = "";
  activeTeam.value = { ...defaultTeam };
  showModal.value = true;
};

// openEditModal opens the form pre-filled with an existing team's data.
const openEditModal = (team) => {
  isEditing.value = true;
  formError.value = "";
  activeTeam.value = { ...team, description: team.description || "", role_template_id: team.role_template_id ?? "" };
  showModal.value = true;
};

// openDeleteConfirm stages a team for the delete-confirmation modal.
const openDeleteConfirm = (team) => {
  teamToDelete.value = team;
  showDeleteModal.value = true;
};

// closeModal hides the edit modal and resets its staged state.
const closeModal = () => {
  if (saving.value) return;
  showModal.value = false;
  activeTeam.value = { ...defaultTeam };
  formError.value = "";
};

const closeDeleteModal = () => {
  if (deleting.value) return;
  showDeleteModal.value = false;
  teamToDelete.value = null;
};

const editModalA11y = useModalA11y(showModal, editDialogRef, { onClose: closeModal });
const deleteModalA11y = useModalA11y(showDeleteModal, deleteDialogRef, { onClose: closeDeleteModal, initialFocus: ".modal-btn.cancel" });

// saveTeam creates or updates a team (POST vs PUT based on isEditing),
// serializing all permission flags and alert-routing fields as form data.
const saveTeam = async () => {
  if (saving.value) return;
  const team = activeTeam.value;
  const name = (team.name || "").trim();
  if (!name) {
    formError.value = "Team name is required.";
    return;
  }
  if (name.length > 100) {
    formError.value = "Team name must not exceed 100 characters.";
    return;
  }
  formError.value = "";

  const isUpdate = isEditing.value;
  const url = isUpdate ? `/api/admin/teams/${encodeURIComponent(team.id)}` : "/api/admin/teams";
  const method = isUpdate ? "PUT" : "POST";

  const form = new URLSearchParams();
  form.append("name", name);
  form.append("description", team.description || "");
  form.append("allowed_containers", (team.allowed_containers || "").trim() || ".*");
  form.append("role_template_id", team.role_template_id ? String(team.role_template_id) : "null");
  form.append("alerts_email_address", (team.alerts_email_address || "").trim());
  for (const hook of webhookFields) {
    form.append(hook.field, (team[hook.field] || "").trim());
    if (isUpdate && team[`clear_${hook.field}`]) form.append(`clear_${hook.field}`, "true");
  }

  // Append all permission fields
  permissionModules.forEach(mod => {
    mod.actions.forEach(action => {
      form.append(action.field, team[action.field] ? "true" : "false");
    });
  });

  saving.value = true;
  try {
    const res = await apiFetch(url, {
      method,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    if (res.ok) {
      showToast("Success", isUpdate ? "Team updated" : "Team created", "success");
      saving.value = false;
      closeModal();
      fetchTeams();
    } else {
      formError.value = await getAPIError(res, "Failed to save team");
    }
  } catch {
    formError.value = "Network error. Please try again.";
  } finally {
    saving.value = false;
  }
};

// confirmDelete deletes the staged team.
const confirmDelete = async () => {
  if (!teamToDelete.value || deleting.value) return;
  deleting.value = true;
  try {
    const res = await apiFetch(`/api/admin/teams/${encodeURIComponent(teamToDelete.value.id)}`, {
      method: "DELETE",
    });
    if (res.ok) {
      showToast("Success", "Team deleted", "success");
      deleting.value = false;
      closeDeleteModal();
      fetchTeams();
    } else {
      showToast("Error", await getAPIError(res, "Failed to delete team"), "error");
    }
  } catch {
    showToast("Error", "Network error while deleting the team", "error");
  } finally {
    deleting.value = false;
  }
};

onMounted(() => {
  fetchTeams();
  fetchRoleTemplates();
  fetchContainers();
});

onUnmounted(() => {
  unmounted = true;
});

defineExpose({ openCreateModal });
</script>
<style scoped>
.action-group {
  display: flex;
  align-items: center;
  gap: 0.5rem;
}

.action-group.justify-end {
  justify-content: flex-end;
}

.modal-card-body {
  max-height: 65vh;
  overflow-y: auto;
}
/* Enhance form styling to match the rest of the application */
.perm-section {
  background: rgba(255, 255, 255, 0.02);
  border: 1px solid rgba(255, 255, 255, 0.05);
  border-radius: 8px;
  padding: 1rem;
}

/* Footer & Buttons */
.modal-card-footer {
  padding: 1.5rem 2rem;
  border-top: 1px solid var(--border);
  display: flex;
  gap: 1rem;
  justify-content: flex-end;
}
.btn-primary {
  background: var(--accent);
  color: white;
  font-family: var(--font-main);
  font-size: 0.95rem;
  font-weight: 700;
  padding: 0.8rem 1.5rem;
  border-radius: 12px;
  border: none;
  cursor: pointer;
  box-shadow: 0 4px 15px rgba(59, 130, 246, 0.3);
  transition: all 0.2s;
}
.btn-primary:hover {
  transform: translateY(-1px);
  box-shadow: 0 6px 20px rgba(59, 130, 246, 0.4);
}
.btn-secondary {
  background: transparent;
  color: var(--text-main);
  font-family: var(--font-main);
  font-size: 0.95rem;
  font-weight: 600;
  padding: 0.8rem 1.5rem;
  border-radius: 12px;
  border: 1px solid var(--border);
  cursor: pointer;
  transition: all 0.2s;
}
.btn-secondary:hover {
  background: var(--bg-subtle);
}
.modal-text-center {
  text-align: center;
}
.modal-actions {
  display: flex;
  gap: 1rem;
  margin-top: 1.5rem;
}
.modal-btn {
  padding: 0.8rem 1.5rem;
  border-radius: 12px;
  font-weight: 700;
  border: none;
  cursor: pointer;
  flex: 1;
}
.modal-btn.cancel {
  background: var(--bg-subtle);
  color: var(--text-main);
}
.modal-btn.confirm.error {
  background: var(--stop);
  color: white;
}
.flex-1 {
  flex: 1;
}

/* Modal General */
.modal-overlay {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.7);
  backdrop-filter: blur(10px);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 5000;
  padding: 1rem;
}

.modal-card {
  width: 100%;
  max-width: 650px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 24px;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  max-height: 90vh;
}

.modal-card-header {
  padding: 1.5rem 2rem;
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
  border-bottom: 1px solid var(--border);
}

.close-btn {
  flex-shrink: 0;
  width: 40px;
  height: 40px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--bg-input);
  color: var(--text-dim);
  cursor: pointer;
  transition: background 0.2s ease, color 0.2s ease, border-color 0.2s ease;
}

.close-btn svg {
  width: 18px;
  height: 18px;
}

.close-btn:hover {
  background: var(--bg-subtle);
  color: var(--text-main);
  border-color: var(--border-active);
}

.header-content {
  display: flex;
  gap: 1.25rem;
  align-items: center;
}
.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 1.5rem;
}
@media (max-width: 768px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
.input-group {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}
.label-caps {
  display: block;
  font-family: var(--font-main);
  text-transform: uppercase;
  font-size: 0.68rem;
  font-weight: 800;
  color: var(--text-dim);
  letter-spacing: 0.05em;
}
.hint-text {
  font-family: var(--font-main);
  font-size: 0.72rem;
  font-weight: 500;
  color: var(--text-mute);
  margin: 0;
}
.modal-card-body {
  padding: 2rem;
  overflow-y: auto;
  flex: 1;
  min-height: 0;
}
.modal-title {
  font-size: 1.25rem;
  font-weight: 800;
  color: var(--text-main);
  margin: 0;
}
.modal-subtitle {
  font-size: 0.85rem;
  color: var(--text-mute);
  margin-top: 0.25rem;
}

.user-cell {
  display: flex;
  align-items: center;
  gap: 0.65rem;
}

.mini-avatar {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--accent-soft);
  color: var(--accent);
  border: 1px solid rgba(var(--accent-rgb), 0.15);
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 0.8rem;
  font-weight: 800;
  flex-shrink: 0;
}

.user-name {
  font-weight: 800;
  color: var(--text-main);
}

.team-error,
.form-error {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--error);
  font-size: 0.85rem;
  font-weight: 600;
  overflow-wrap: anywhere;
}

.team-error {
  justify-content: space-between;
  padding: 0.75rem 1rem;
  margin-bottom: 1rem;
  border: 1px solid var(--error);
  border-radius: 12px;
  background: rgba(var(--error-rgb), 0.08);
}

.form-error {
  margin-right: auto;
}

.clear-hook {
  display: flex;
  align-items: center;
  gap: 0.4rem;
  font-size: 0.75rem;
  color: var(--text-mute);
  cursor: pointer;
}

.btn-primary:disabled,
.btn-secondary:disabled,
.modal-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
  transform: none;
}

.tag {
  overflow-wrap: anywhere;
}

@media (max-width: 640px) {
  .modal-card-header,
  .modal-card-footer {
    padding: 1rem;
  }
  .modal-card-body {
    padding: 1rem;
  }
  .modal-card-footer {
    flex-wrap: wrap;
  }
}
</style>
