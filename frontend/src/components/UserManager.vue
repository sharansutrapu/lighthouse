<template>
  <div class="user-manager">
    <div v-if="staffError" class="user-error" role="alert">
      <span>{{ staffError }}</span>
      <button type="button" class="btn-secondary" @click="fetchStaff">Retry</button>
    </div>
    <div class="premium-table-container" :class="{ embedded }" :aria-busy="staffLoading ? 'true' : 'false'">
      <table class="premium-table admin-table">
        <thead>
          <tr>
            <th>User</th>
            <th>Role</th>
            <th>2FA</th>
            <th>Permissions</th>
            <th>Status</th>
            <th class="text-right">Actions</th>
          </tr>
        </thead>
        <tbody v-if="displayUsers.length > 0">
          <tr v-for="u in displayUsers" :key="u.id">
            <td data-label="User">
              <div class="user-cell">
                <div class="user-info">
                  <span class="user-name">{{ u.username }}</span>
                  <span v-if="u.identity?.locked_until" class="badge badge-warning mini" style="margin-left: 0.4rem;">LOCKED</span>
                </div>
              </div>
            </td>
            <td data-label="Role">
              <span
                :class="['badge', u.is_admin ? 'badge-warning' : 'badge-dim']"
              >
                {{ u.is_admin ? "ADMIN" : "STAFF" }}
              </span>
            </td>
            <td data-label="2FA">
              <span
                :class="['badge', u.identity?.mfa_enabled ? 'badge-success' : 'badge-dim']"
              >
                {{ u.identity?.mfa_enabled ? "On" : "Off" }}
              </span>
            </td>
            <td data-label="Permissions">
              <div class="perm-tags">
                <span v-if="u.is_admin" class="badge badge-success"
                  >ALL ACCESS</span
                >
                <template v-else>
                  <span v-if="u.can_start" class="badge badge-dim mini"
                    >START</span
                  >
                  <span v-if="u.can_stop" class="badge badge-dim mini"
                    >STOP</span
                  >
                  <span v-if="u.can_restart" class="badge badge-dim mini"
                    >RESTART</span
                  >
                  <span
                    v-if="envShellPermission && u.can_shell"
                    class="badge badge-dim mini"
                    >SHELL</span
                  >
                  <span
                    v-if="!u.can_start && !u.can_stop && !u.can_restart && !(envShellPermission && u.can_shell)"
                    class="badge badge-dim mini"
                    >READ-ONLY</span
                  >
                </template>
              </div>
            </td>
            <td data-label="Status">
              <div
                :class="[
                  'premium-toggle',
                  { active: u.is_active, disabled: u.id === 1 || u.id === sharedState.currentUser?.id || togglingUserId === u.id },
                ]"
                role="switch"
                :aria-checked="u.is_active ? 'true' : 'false'"
                :aria-label="`${u.username} account is ${u.is_active ? 'active' : 'disabled'}`"
                :aria-disabled="u.id === 1 || u.id === sharedState.currentUser?.id ? 'true' : 'false'"
                :tabindex="u.id === 1 || u.id === sharedState.currentUser?.id ? -1 : 0"
                :title="u.id === sharedState.currentUser?.id ? 'You cannot disable your own account' : null"
                @click="u.id !== 1 && u.id !== sharedState.currentUser?.id && toggleUserStatus(u)"
                @keydown.enter.prevent="u.id !== 1 && u.id !== sharedState.currentUser?.id && toggleUserStatus(u)"
                @keydown.space.prevent="u.id !== 1 && u.id !== sharedState.currentUser?.id && toggleUserStatus(u)"
              >
                <div class="toggle-rail">
                  <div class="toggle-handle"></div>
                </div>
                <span class="status-label">{{
                  u.is_active ? "Active" : "Disabled"
                }}</span>
              </div>
            </td>
            <td class="text-right" data-label="Actions">
              <div class="action-group justify-end" v-if="u.id !== sharedState.currentUser?.id">
                <button
                  type="button"
                  @click="openResetMfa(u)"
                  class="icon-btn"
                  :disabled="!u.identity?.mfa_enabled"
                  data-tooltip="Reset 2FA"
                  :aria-label="`Reset 2FA for ${u.username}`"
                >
                  <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                    <path d="M9 12l2 2 4-4"></path>
                  </svg>
                </button>
                <button
                  type="button"
                  @click="openRevokeSessions(u)"
                  class="icon-btn"
                  :disabled="!u.identity?.active_sessions"
                  data-tooltip="Revoke Sessions"
                  :aria-label="`Revoke sessions of ${u.username}`"
                >
                  <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5">
                    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
                    <polyline points="16 17 21 12 16 7"></polyline>
                    <line x1="21" y1="12" x2="9" y2="12"></line>
                  </svg>
                </button>
                <button
                  type="button"
                  @click="openResetPassword(u)"
                  class="icon-btn"
                  data-tooltip="Reset Password"
                  :aria-label="`Reset password of ${u.username}`"
                >
                  <svg
                    viewBox="0 0 24 24"
                    width="14"
                    height="14"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="3"
                  >
                    <rect
                      x="3"
                      y="11"
                      width="18"
                      height="11"
                      rx="2"
                      ry="2"
                    ></rect>
                    <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                  </svg>
                </button>
                <button
                  v-if="u.id !== 1"
                  type="button"
                  @click="openPermissions(u)"
                  class="icon-btn"
                  data-tooltip="Manage Permissions"
                  :aria-label="`Manage permissions of ${u.username}`"
                >
                  <svg
                    viewBox="0 0 24 24"
                    width="14"
                    height="14"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="3"
                  >
                    <path
                      d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"
                    ></path>
                  </svg>
                </button>
                <button
                  v-if="u.id !== 1"
                  type="button"
                  @click="openDeleteConfirm(u)"
                  class="icon-btn stop"
                  data-tooltip="Delete User"
                  :aria-label="`Delete ${u.username}`"
                >
                  <svg
                    viewBox="0 0 24 24"
                    width="14"
                    height="14"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="3"
                  >
                    <polyline points="3 6 5 6 21 6"></polyline>
                    <path
                      d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"
                    ></path>
                  </svg>
                </button>
              </div>
            </td>
          </tr>
        </tbody>
        <tbody v-else>
          <tr>
            <td colspan="6">
              <div class="empty-state-wrapper">
                <div class="empty-state-content">
                  <div class="empty-icon-box">
                    <svg
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="1.5"
                    >
                      <path
                        d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"
                      ></path>
                      <circle cx="9" cy="7" r="4"></circle>
                      <line x1="23" y1="11" x2="17" y2="11"></line>
                    </svg>
                  </div>
                  <template v-if="staffLoading">
                    <p class="empty-text" role="status">Loading users...</p>
                  </template>
                  <template v-else>
                    <h4 class="empty-title">No Staff Members</h4>
                    <p class="empty-text">
                      Click the 'Add User' button to create your first staff
                      account.
                    </p>
                  </template>
                </div>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <nav v-if="totalPages > 1" class="user-pagination" aria-label="User pages">
      <button type="button" class="btn-secondary" :disabled="page <= 1 || staffLoading" @click="goToPage(page - 1)">
        {{ t("users.prev") }}
      </button>
      <span class="user-page-info" aria-live="polite">{{ t("users.pageInfo", { page, pages: totalPages, total: totalUsers }) }}</span>
      <button type="button" class="btn-secondary" :disabled="page >= totalPages || staffLoading" @click="goToPage(page + 1)">
        {{ t("users.next") }}
      </button>
    </nav>

    <!-- IMPROVED CREATE/EDIT MODAL -->
    <Teleport to="body">
      <Transition name="modal-bounce">
        <div
          v-if="showCreateModal || showPermissionsModal"
          class="modal-overlay"
          role="presentation"
          @keydown="editModalA11y.onKeydown"
        >
          <form
            ref="editDialogRef"
            class="modal-card wide-modal glass shadow-2xl"
            role="dialog"
            aria-modal="true"
            aria-labelledby="user-modal-title"
            tabindex="-1"
            novalidate
            @submit.prevent="showCreateModal ? createUser() : updatePermissions()"
          >
            <div class="modal-card-header">
              <div class="header-content">
                <div class="header-icon">
                  <svg
                    v-if="showCreateModal"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                  >
                    <path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path>
                    <circle cx="9" cy="7" r="4"></circle>
                    <line x1="19" y1="8" x2="19" y2="14"></line>
                    <line x1="16" y1="11" x2="22" y2="11"></line>
                  </svg>
                  <svg
                    v-else
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                  >
                    <path
                      d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"
                    ></path>
                  </svg>
                </div>
                <div>
                  <h3 id="user-modal-title" class="modal-title">
                    {{
                      showCreateModal ? "New Staff Member" : "Edit Permissions"
                    }}
                  </h3>
                  <p class="modal-subtitle">
                    {{
                      showCreateModal
                        ? "Configure credentials and access rights"
                        : `Updating access for ${editingUser?.username}`
                    }}
                  </p>
                </div>
              </div>
              <button type="button" class="close-btn" @click="closeAllModals" aria-label="Close">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
                  <line x1="18" y1="6" x2="6" y2="18"></line>
                  <line x1="6" y1="6" x2="18" y2="18"></line>
                </svg>
              </button>
            </div>
            <div class="modal-card-body">
                <div v-if="showCreateModal" class="form-grid">
                  <div class="input-group" role="radiogroup" aria-label="Sign-in method" style="grid-column: span 2; display: flex; gap: 1rem; margin-bottom: 0.5rem; justify-content: center;">
                    <label style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
                      <input type="radio" v-model="newUser.authMethod" value="local" /> Local Credentials
                    </label>
                    <label style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
                      <input type="radio" v-model="newUser.authMethod" value="invite" /> Email Invite
                    </label>
                  </div>

                  <template v-if="newUser.authMethod === 'local'">
                    <div class="input-group">
                      <label class="label-caps" for="new-user-name">Username</label>
                      <input id="new-user-name" type="text" v-model="newUser.username" class="premium-input" placeholder="e.g. admin" maxlength="100" autocomplete="off" required />
                    </div>
                    <div class="input-group">
                      <label class="label-caps" for="new-user-password">Initial Password</label>
                      <input id="new-user-password" type="password" v-model="newUser.password" class="premium-input" placeholder="At least 8 characters" autocomplete="new-password" required />
                    </div>
                  </template>

                  <template v-else>
                    <div class="input-group">
                      <label class="label-caps" for="new-user-email">Email Address</label>
                      <input
                        id="new-user-email"
                        type="email"
                        autocomplete="off"
                        required
                        v-model="newUser.email"
                        class="premium-input"
                        placeholder="e.g. staff@company.com"
                      />
                    </div>
                  </template>

                  <div v-if="sharedState.currentUser?.is_admin" class="input-group" style="grid-column: span 2;">
                    <span class="label-caps" style="margin-bottom: 0.5rem; display: block;">Administrative Rights</span>
                    <div
                      :class="[
                        'premium-toggle',
                        { active: newUser.is_admin }
                      ]"
                      role="switch"
                      tabindex="0"
                      :aria-checked="newUser.is_admin ? 'true' : 'false'"
                      aria-label="Grant full admin access"
                      @click="newUser.is_admin = !newUser.is_admin"
                      @keydown.enter.prevent="newUser.is_admin = !newUser.is_admin"
                      @keydown.space.prevent="newUser.is_admin = !newUser.is_admin"
                      style="width: fit-content; display: inline-flex;"
                    >
                      <div class="toggle-rail">
                        <div class="toggle-handle"></div>
                      </div>
                      <span class="status-label" style="margin-left: 0.5rem; font-weight: 600; font-size: 0.85rem; color: var(--text-main);">
                        {{ newUser.is_admin ? "Full Admin Access Granted" : "Grant Full Admin Access" }}
                      </span>
                    </div>
                  </div>

                  <div v-if="!activeUser.team_id && !newUser.is_admin" class="input-group" :style="{ gridColumn: newUser.authMethod === 'invite' ? 'auto' : 'span 2' }">
                    <label class="label-caps" for="new-user-role">Assign Role Template</label>
                    <select id="new-user-role" v-model="newUser.role_template_id" class="premium-input">
                      <option v-for="role in roleTemplates" :key="role.id" :value="role.id">
                        {{ role.name }}
                      </option>
                    </select>
                  </div>

                  <p v-if="newUser.authMethod === 'invite'" class="hint-text text-center mt-2" style="grid-column: span 2;">
                    An invite link will be sent to the user via email. They must log in using Google OAuth.
                  </p>
                </div>

                <template v-if="!newUser.is_admin">
                  <div class="input-group mb-4" style="padding: 0 1.5rem;">
                  <label class="label-caps" for="user-team">Assign Team (Optional)</label>
                  <select id="user-team" v-model="activeUser.team_id" class="premium-input">
                    <option value="">No Team</option>
                    <option v-for="team in teamsList" :key="team.id" :value="team.id">
                      {{ team.name }}
                    </option>
                  </select>
                  <p class="hint-text mt-1">User inherits Team's allowed containers and action rights</p>
                </div>

                <div v-if="activeUser.team_id" class="inherited-info-box mx-6 mb-4">
                  <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="10"></circle>
                    <path d="M12 16v-4"></path>
                    <path d="M12 8h.01"></path>
                  </svg>
                  <p>Role Template, Action Rights, and Container Visibility are managed by the assigned Team.</p>
                </div>

                <div v-if="!activeUser.team_id">
                  <div class="perm-section">
                    <span class="label-caps">Container Visibility</span>
                    <div class="access-toggle-container">
                  <button
                    type="button"
                    :class="['access-choice', { active: isRestricted }]"
                    :aria-pressed="isRestricted ? 'true' : 'false'"
                    @click="setRestricted(true)"
                  >
                    <span class="dot"></span> Restricted Access
                  </button>
                  <button
                    type="button"
                    :class="['access-choice', { active: !isRestricted }]"
                    :aria-pressed="!isRestricted ? 'true' : 'false'"
                    @click="setRestricted(false)"
                  >
                    <span class="dot"></span> Full Visibility
                  </button>
                </div>

                <Transition name="slide-down">
                  <div v-if="isRestricted" class="pattern-box">
                    <label class="label-caps" for="user-patterns">Allowed Patterns</label>
                    <div class="pattern-input-wrap">
                      <input
                        id="user-patterns"
                        type="text"
                        v-model="activeUser.allowed_containers"
                        class="premium-input"
                        placeholder="e.g. api-*, prod-web, ^front.*"
                        autocomplete="off"
                        @focus="onPatternFocus"
                        @blur="hidePatternSuggestions"
                        @input="patternSuggestionsOpen = true"
                      />
                      <Transition name="fade">
                        <ul
                          v-if="patternSuggestionsOpen && filteredPatternSuggestions.length"
                          class="pattern-suggestions"
                          role="listbox"
                        >
                          <li
                            v-for="name in filteredPatternSuggestions"
                            :key="name"
                            role="option"
                          >
                            <button
                              type="button"
                              class="pattern-suggestion-btn"
                              @mousedown.prevent="applyPatternSuggestion(name)"
                            >
                              <span class="suggestion-dot"></span>
                              {{ name }}
                            </button>
                          </li>
                        </ul>
                      </Transition>
                    </div>

                    <div v-if="runningContainerNames.length" class="pattern-fleet mt-3">
                      <div class="pattern-fleet-head">
                        <span class="label-caps label-caps-inline">Running containers</span>
                        <span class="pattern-fleet-count">{{ availableFleetNames.length }} available</span>
                        <button
                          v-if="runningContainerNames.length > fleetInlineLimit"
                          type="button"
                          class="pattern-fleet-toggle"
                          @click="fleetExpanded = !fleetExpanded"
                        >
                          {{ fleetExpanded ? "Hide list" : "Browse all" }}
                        </button>
                      </div>
                      <p
                        v-if="runningContainerNames.length > fleetInlineLimit && !fleetExpanded"
                        class="pattern-fleet-hint"
                      >
                        Type in the field for quick picks, or browse the full running list.
                      </p>
                      <div
                        v-show="showFleetList"
                        class="pattern-fleet-chips"
                        :class="{ scrollable: runningContainerNames.length > fleetInlineLimit }"
                      >
                        <button
                          v-for="name in availableFleetNames"
                          :key="name"
                          type="button"
                          class="pattern-fleet-chip"
                          @click="applyPatternSuggestion(name, false)"
                        >
                          {{ name }}
                        </button>
                        <span
                          v-if="!availableFleetNames.length"
                          class="pattern-fleet-all-added"
                        >
                          All running containers are already in the pattern.
                        </span>
                      </div>
                    </div>
                    <p v-else-if="containersLoaded" class="pattern-fleet-empty mt-3">
                      No running containers on this host right now.
                    </p>

                    <div class="pattern-examples mt-3">
                      <div class="example-item">
                        <code class="tag">api-*</code>
                        <span class="desc">Wildcard (matches api-v1, api-db, etc)</span>
                      </div>
                      <div class="example-item">
                        <code class="tag">^prod-.*</code>
                        <span class="desc">Regex (advanced matching)</span>
                      </div>
                      <div class="example-item">
                        <code class="tag">mysql, redis</code>
                        <span class="desc">Multiple (comma separated)</span>
                      </div>
                    </div>
                  </div>
                </Transition>

                  </div>

                <div class="perm-section perm-section-compact mt-4">
                  <span class="label-caps">Action Rights</span>
                  
                  <div v-for="mod in permissionModules" :key="mod.name" class="perm-module">
                    <h4 class="module-title">{{ mod.name }}</h4>
                    <div class="modern-rights-grid">
                      <label
                        v-for="action in mod.actions"
                        :key="action.field"
                        class="right-card"
                        :class="{ checked: activeUser[showCreateModal ? action.createField : action.field] }"
                      >
                        <input
                          type="checkbox"
                          v-model="activeUser[showCreateModal ? action.createField : action.field]"
                        />
                        <div class="right-card-content">
                          <div class="custom-check">
                            <svg v-if="activeUser[showCreateModal ? action.createField : action.field]" viewBox="0 0 24 24" width="12" height="12" stroke="currentColor" stroke-width="3" fill="none"><polyline points="20 6 9 17 4 12"></polyline></svg>
                          </div>
                          <span class="right-label">{{ action.label }}</span>
                        </div>
                      </label>
                    </div>
                  </div>
                </div>
            </div> <!-- End of v-if !activeUser.team_id -->
            </template>
            </div>

            <div class="modal-card-footer">
              <p v-if="createError" class="form-error" role="alert">{{ createError }}</p>
              <button type="button" @click="closeAllModals" class="btn-secondary" :disabled="isProcessing">
                Cancel
              </button>
              <button
                type="submit"
                class="btn-primary"
                :disabled="isProcessing"
              >
                {{ isProcessing ? "Processing..." : (showCreateModal ? "Create Account" : "Save Changes") }}
              </button>
            </div>
          </form>
        </div>
      </Transition>
    </Teleport>

    <!-- DELETE CONFIRMATION MODAL -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showDeleteModal" class="modal-overlay" role="presentation" @click.self="closeAllModals" @keydown="deleteModalA11y.onKeydown">
          <div ref="deleteDialogRef" class="modal-content shadow-2xl" role="alertdialog" aria-modal="true" aria-labelledby="user-delete-title" aria-describedby="user-delete-desc" tabindex="-1">
            <div class="modal-icon error">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24" aria-hidden="true">
                <path stroke-linecap="round" stroke-linejoin="round" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
              </svg>
            </div>
            <h3 id="user-delete-title">Delete Account?</h3>
            <p id="user-delete-desc">Permanently remove <strong>{{ userToDelete?.username }}</strong>?</p>
            <div class="modal-actions" style="margin-top: 1.5rem">
              <button type="button" @click="closeAllModals" class="modal-btn cancel" :disabled="isProcessing">Keep User</button>
              <button type="button" @click="confirmDelete" class="modal-btn confirm error" :disabled="isProcessing">
                {{ isProcessing ? "Deleting..." : "Yes, Delete" }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- RESET PASSWORD MODAL -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showResetModal" class="modal-overlay" role="presentation" @click.self="closeAllModals" @keydown="resetModalA11y.onKeydown">
          <form ref="resetDialogRef" class="modal-content shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="user-reset-title" tabindex="-1" novalidate @submit.prevent="confirmResetPassword">
            <div class="modal-icon warning">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24" aria-hidden="true">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
              </svg>
            </div>
            <h3 id="user-reset-title">Reset Password</h3>
            <p>Update credentials for <strong>{{ resetTargetUser?.username }}</strong></p>
            
            <div style="margin: 1.5rem 0;">
              <input
                type="password"
                v-model="resetPassword"
                class="premium-input"
                placeholder="New Secure Password"
                aria-label="New password"
                autocomplete="new-password"
                :disabled="isProcessing"
                :aria-invalid="resetError ? 'true' : 'false'"
                @input="resetError = ''"
                style="width: 100%;"
              />
              <p v-if="resetError" class="form-error mt-2" role="alert">{{ resetError }}</p>
              <p class="hint-text mt-2 text-center" style="font-size: 0.85rem;">
                {{ t("users.resetPasswordHint") }}
              </p>
            </div>

            <div class="modal-actions" style="margin-top: 1.5rem">
              <button type="button" @click="closeAllModals" class="modal-btn cancel" :disabled="isProcessing">Cancel</button>
              <button type="submit" class="modal-btn confirm warning" :disabled="isProcessing">
                {{ isProcessing ? "Updating..." : "Update Password" }}
              </button>
            </div>
          </form>
        </div>
      </Transition>
    </Teleport>

    <!-- RESET MFA MODAL -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showResetMfaModal" class="modal-overlay" role="presentation" @click.self="closeAllModals" @keydown="mfaModalA11y.onKeydown">
          <div ref="mfaDialogRef" class="modal-content shadow-2xl" role="alertdialog" aria-modal="true" aria-labelledby="user-mfa-title" aria-describedby="user-mfa-desc" tabindex="-1">
            <div class="modal-icon warning">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24" aria-hidden="true">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
              </svg>
            </div>
            <h3 id="user-mfa-title">Reset Two-Factor Authentication?</h3>
            <p id="user-mfa-desc">
              Remove 2FA and recovery codes for <strong>{{ identityActionUser?.username }}</strong>? They will be able to sign in with their password alone (or enrol again if required).
            </p>
            <div class="modal-actions" style="margin-top: 1.5rem">
              <button type="button" @click="closeAllModals" class="modal-btn cancel" :disabled="isProcessing">Cancel</button>
              <button type="button" @click="confirmResetMfa" class="modal-btn confirm warning" :disabled="isProcessing">
                {{ isProcessing ? "Resetting..." : "Reset 2FA" }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- REVOKE SESSIONS MODAL -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showRevokeSessionsModal" class="modal-overlay" role="presentation" @click.self="closeAllModals" @keydown="revokeModalA11y.onKeydown">
          <div ref="revokeDialogRef" class="modal-content shadow-2xl" role="alertdialog" aria-modal="true" aria-labelledby="user-revoke-title" aria-describedby="user-revoke-desc" tabindex="-1">
            <div class="modal-icon error">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24" aria-hidden="true">
                <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
                <polyline points="16 17 21 12 16 7"></polyline>
                <line x1="21" y1="12" x2="9" y2="12"></line>
              </svg>
            </div>
            <h3 id="user-revoke-title">Revoke Active Sessions?</h3>
            <p id="user-revoke-desc">
              Sign <strong>{{ identityActionUser?.username }}</strong> out of all {{ identityActionUser?.identity?.active_sessions || 0 }} active session(s)?
            </p>
            <label style="display: flex; align-items: center; justify-content: center; gap: 0.5rem; margin-top: 1rem; font-size: 0.85rem; color: var(--text-dim); cursor: pointer;">
              <input v-model="revokeIncludeTokens" type="checkbox" />
              Also revoke personal access tokens
            </label>
            <div class="modal-actions" style="margin-top: 1.5rem">
              <button type="button" @click="closeAllModals" class="modal-btn cancel" :disabled="isProcessing">Cancel</button>
              <button type="button" @click="confirmRevokeSessions" class="modal-btn confirm error" :disabled="isProcessing">
                {{ isProcessing ? "Revoking..." : "Revoke Sessions" }}
              </button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- INVITE LINK MODAL (shown when no SMTP server is configured) -->
    <Teleport to="body">
      <Transition name="fade">
        <div v-if="showInviteModal" class="modal-overlay" role="presentation" @click.self="closeAllModals" @keydown="inviteModalA11y.onKeydown">
          <div ref="inviteDialogRef" class="modal-content shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="user-invite-title" aria-describedby="user-invite-desc" tabindex="-1">
            <h3 id="user-invite-title">Invitation created</h3>
            <p id="user-invite-desc">
              No email server is configured, so the invitation was not emailed. Send this link to the user yourself. It expires in 24 hours.
            </p>
            <input
              type="text"
              class="premium-input invite-link"
              :value="inviteLink"
              readonly
              aria-label="Invitation link"
              @focus="$event.target.select()"
            />
            <div class="modal-actions" style="margin-top: 1.5rem">
              <button type="button" @click="closeAllModals" class="modal-btn cancel">Close</button>
              <button type="button" @click="copyInviteLink" class="modal-btn confirm">Copy link</button>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>
  </div></template>

<script setup>
// Admin panel for managing local/OAuth staff accounts: create, enable/disable,
// reset password, edit per-user permissions and container-visibility
// restrictions (with a live-fleet autocomplete for the allowed_containers
// pattern), and delete.
import { ref, computed, onMounted, onUnmounted } from "vue";
import { showToast, sharedState } from "../utils/sharedState";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { mergeUserStatus } from "../features/identity/helpers";
import { confirmDialog } from "./ui/useConfirm.js";
import { useModalA11y } from "./ui/useModalA11y.js";
import { t } from "../i18n/index.js";

// The parent still passes the session token; requests authenticate through
// apiFetch, which always uses the freshest one.
defineProps({
  token: String,
  embedded: { type: Boolean, default: false },
});
const emit = defineEmits(["update-count"]);

let unmounted = false;
let staffSequence = 0;

const envShellPermission = computed(() => sharedState.envShellPermission === true);

const baseActionRights = [
  { label: "Start Container", field: "can_start", createField: "canStart" },
  { label: "Stop Container", field: "can_stop", createField: "canStop" },
  { label: "Restart Container", field: "can_restart", createField: "canRestart" },
  { label: "Delete Container", field: "can_delete", createField: "canDelete" },
];

const permissionModules = computed(() => {
  const containerActions = [...baseActionRights];
  if (envShellPermission.value) {
    containerActions.push({ label: "Terminal Access", field: "can_shell", createField: "canShell" });
  }

  return [
    {
      name: "Containers",
      actions: containerActions
    },
    {
      name: "System Health",
      actions: [
        { label: "View System Health", field: "can_view_system_health", createField: "canViewSystemHealth" }
      ]
    },
    {
      name: "Vulnerability Scans",
      actions: [
        { label: "Run Scans", field: "can_run_scans", createField: "canRunScans" }
      ]
    },
    {
      name: "Deployments & Stacks",
      actions: [
        { label: "Create Deployment", field: "can_create_deployments", createField: "canCreateDeployments" },
        { label: "Edit Inline", field: "can_edit_deployments", createField: "canEditDeployments" },
        { label: "Delete Deployment", field: "can_delete_deployments", createField: "canDeleteDeployments" }
      ]
    }
  ];
});

const staffUsers = ref([]);
const staffLoading = ref(false);
const staffError = ref("");
const page = ref(1);
const totalPages = ref(1);
const totalUsers = ref(0);
const togglingUserId = ref(null);
const createError = ref("");
const inviteLink = ref("");
const showInviteModal = ref(false);
const roleTemplates = ref([]);
const teamsList = ref([]);
const showCreateModal = ref(false);
const isProcessing = ref(false);
const showPermissionsModal = ref(false);
const showDeleteModal = ref(false);
const showResetModal = ref(false);
const showResetMfaModal = ref(false);
const showRevokeSessionsModal = ref(false);
const revokeIncludeTokens = ref(false);
const resetPassword = ref("");
const resetError = ref("");

const newUser = ref({
  authMethod: "local",
  username: "",
  password: "",
  email: "",
  role_template_id: "",
  is_restricted: true,
  allowed_containers: ".*",
  team_id: "",
  is_admin: false,
});
const editingUser = ref({});
const resetTargetUser = ref(null);
const identityActionUser = ref(null);
const userToDelete = ref(null);

const activeUser = computed(() =>
  showCreateModal.value ? newUser.value : editingUser.value,
);
const displayUsers = computed(() =>
  staffUsers.value,
);
const isRestricted = computed(() =>
  showCreateModal.value
    ? newUser.value.is_restricted
    : editingUser.value.is_restricted_access,
);

// setRestricted toggles restricted-container-access mode for the active user
// (create or edit) and lazily loads the running fleet for autocomplete.
const setRestricted = (val) => {
  if (showCreateModal.value) newUser.value.is_restricted = val;
  else editingUser.value.is_restricted_access = val;
  if (val) fetchRunningContainers();
};

const fleetContainers = ref([]);
const containersLoaded = ref(false);
const patternSuggestionsOpen = ref(false);
const fleetExpanded = ref(false);
const fleetInlineLimit = 6;
let patternBlurTimer = null;

const runningContainerNames = computed(() =>
  fleetContainers.value
    .filter((c) => c.state === "running")
    .map((c) => c.name)
    .sort((a, b) => a.localeCompare(b)),
);

const selectedPatternNames = computed(() => {
  const val = activeUser.value?.allowed_containers || "";
  if (!val.trim() || val.trim() === ".*") return new Set();
  return new Set(
    val
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean),
  );
});

const availableFleetNames = computed(() =>
  runningContainerNames.value.filter((n) => !selectedPatternNames.value.has(n)),
);

const showFleetList = computed(
  () =>
    runningContainerNames.value.length <= fleetInlineLimit || fleetExpanded.value,
);

const patternQuery = computed(() => {
  const val = activeUser.value?.allowed_containers || "";
  const segment = val.split(",").pop()?.trim() || "";
  return segment === ".*" ? "" : segment;
});

const filteredPatternSuggestions = computed(() => {
  const q = patternQuery.value.toLowerCase();
  const selected = new Set(
    (activeUser.value?.allowed_containers || "")
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean),
  );
  let names = runningContainerNames.value.filter((n) => !selected.has(n));
  if (q) {
    names = names.filter((n) => n.toLowerCase().includes(q));
  }
  return names.slice(0, 8);
});

// fetchRunningContainers loads the currently-running fleet, used to build
// the allowed_containers autocomplete suggestions.
let fleetLoading = false;
const fetchRunningContainers = async () => {
  if (fleetLoading) return;
  fleetLoading = true;
  try {
    const res = await apiFetch("/api/containers");
    if (res.ok && !unmounted) {
      const data = await res.json();
      fleetContainers.value = Array.isArray(data) ? data : [];
    }
  } catch {
    // Suggestions are optional; the pattern can still be typed by hand.
  } finally {
    fleetLoading = false;
    containersLoaded.value = true;
  }
};

// onPatternFocus opens the suggestion dropdown and (re)loads the fleet list.
const onPatternFocus = () => {
  clearTimeout(patternBlurTimer);
  patternSuggestionsOpen.value = true;
  if (!containersLoaded.value) fetchRunningContainers();
};

// hidePatternSuggestions closes the dropdown after a short delay so a click
// on a suggestion still registers before blur hides it.
const hidePatternSuggestions = () => {
  patternBlurTimer = setTimeout(() => {
    patternSuggestionsOpen.value = false;
  }, 150);
};

// applyPatternSuggestion appends (or, for the typed-in autocomplete only, replaces
// the in-progress last segment of) the allowed_containers comma list with the
// chosen container name. The fleet chips always append, so clicking one never
// overwrites a pattern that is already complete (e.g. "api-*").
const applyPatternSuggestion = (name, replaceInProgress = true) => {
  const target = activeUser.value;
  const val = (target.allowed_containers || "").trim();
  const existing = val && val !== ".*"
    ? val.split(",").map((p) => p.trim()).filter(Boolean)
    : [];

  if (existing.includes(name)) return;

  const query = patternQuery.value;
  if (!existing.length) {
    target.allowed_containers = name;
    return;
  }

  const lastIdx = existing.length - 1;
  if (
    replaceInProgress &&
    query &&
    existing[lastIdx].toLowerCase().includes(query.toLowerCase()) &&
    existing[lastIdx] !== name
  ) {
    existing[lastIdx] = name;
    target.allowed_containers = existing.join(", ");
    return;
  }

  target.allowed_containers = [...existing, name].join(", ");
};

// closeAllModals hides every modal owned by this component and clears their staged state.
// It is ignored while a request is running so its outcome cannot be lost.
const closeAllModals = () => {
  if (isProcessing.value) return;
  showCreateModal.value = false;
  showInviteModal.value = false;
  inviteLink.value = "";
  createError.value = "";
  showPermissionsModal.value = false;
  showDeleteModal.value = false;
  showResetModal.value = false;
  showResetMfaModal.value = false;
  showRevokeSessionsModal.value = false;
  revokeIncludeTokens.value = false;
  resetPassword.value = "";
  resetError.value = "";
  resetTargetUser.value = null;
  identityActionUser.value = null;
  patternSuggestionsOpen.value = false;
  fleetExpanded.value = false;
  containersLoaded.value = false;
  fleetContainers.value = [];
};

// fetchStaff loads one page of users for the admin table along with MFA/session
// status. A newer call supersedes an older one still in flight.
const fetchStaff = async () => {
  const seq = ++staffSequence;
  staffLoading.value = true;
  staffError.value = "";
  try {
    const res = await apiFetch(`/api/admin/users?page=${page.value}`);
    if (seq !== staffSequence || unmounted) return;
    if (!res.ok) {
      staffError.value = await getAPIError(res, `Could not load users (HTTP ${res.status}).`);
      return;
    }
    const data = await res.json();
    const pages = Math.max(1, Number(data.pages) || 1);
    if (page.value > pages) {
      page.value = pages;
      fetchStaff();
      return;
    }
    const rawUsers = Array.isArray(data.users) ? data.users : [];
    let statusRows = [];
    if (rawUsers.length > 0) {
      const ids = rawUsers.map((u) => u.id).join(",");
      const statusRes = await apiFetch(`/api/admin/identity/users?ids=${encodeURIComponent(ids)}`).catch(() => null);
      if (statusRes?.ok) {
        statusRows = await statusRes.json().catch(() => []);
      }
    }
    if (seq !== staffSequence || unmounted) return;
    staffUsers.value = mergeUserStatus(rawUsers, statusRows);
    totalPages.value = pages;
    totalUsers.value = Number(data.total) || rawUsers.length;
    emit("update-count", totalUsers.value);
  } catch {
    if (seq === staffSequence && !unmounted) staffError.value = "Could not reach the server to load users.";
  } finally {
    if (seq === staffSequence) staffLoading.value = false;
  }
};

const goToPage = (next) => {
  if (next < 1 || next > totalPages.value || next === page.value) return;
  page.value = next;
  fetchStaff();
};
// fetchRoleTemplates loads permission presets and defaults the create-user
// form to the first available template.
const fetchRoleTemplates = async () => {
  try {
    const res = await apiFetch("/api/admin/role_templates");
    if (res.ok && !unmounted) {
      const data = await res.json();
      roleTemplates.value = Array.isArray(data) ? data : [];
      if (roleTemplates.value.length > 0 && !newUser.value.role_template_id) {
        newUser.value.role_template_id = roleTemplates.value[0].id;
      }
    }
  } catch {
    // The template dropdown stays empty; the user can still pick a team or admin.
  }
};

// fetchTeams loads teams for the create/edit user team-assignment dropdown.
const fetchTeams = async () => {
  try {
    const res = await apiFetch("/api/admin/teams");
    if (res.ok && !unmounted) {
      const data = await res.json();
      teamsList.value = Array.isArray(data) ? data : [];
    }
  } catch {
    // The team dropdown stays empty.
  }
};

const emptyNewUser = () => ({
  authMethod: "local",
  username: "",
  password: "",
  email: "",
  role_template_id: roleTemplates.value.length > 0 ? roleTemplates.value[0].id : "",
  is_restricted: true,
  allowed_containers: ".*",
  team_id: "",
  is_admin: false,
});

// validateNewUser returns a message describing the first problem with the
// create form, or "" when it can be submitted.
const validateNewUser = () => {
  const u = newUser.value;
  if (u.authMethod === "invite") {
    if (!u.email.trim()) return "Enter the email address to invite.";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(u.email.trim())) return "Enter a valid email address.";
  } else {
    if (!u.username.trim()) return "Username is required.";
    if (u.username.trim().length > 100) return "Username must not exceed 100 characters.";
    if (!u.password) return "An initial password is required.";
    if (u.password.length < 8) return "Password must be at least 8 characters.";
    if (u.password.length > 128) return "Password must not exceed 128 characters.";
  }
  if (!u.is_admin && !u.role_template_id && !u.team_id) {
    return "Choose a role template or assign a team.";
  }
  return "";
};

// createUser submits the new-user form; supports both local
// (username/password) and invite (email-only, OAuth-linked-later) auth methods.
const createUser = async () => {
  if (isProcessing.value) return;
  const problem = validateNewUser();
  if (problem) {
    createError.value = problem;
    return;
  }
  createError.value = "";

  isProcessing.value = true;
  try {
    const formData = new FormData();
    formData.append("authMethod", newUser.value.authMethod);
    if (newUser.value.authMethod === 'invite') {
      formData.append("email", newUser.value.email.trim());
    } else {
      formData.append("username", newUser.value.username.trim());
      formData.append("password", newUser.value.password);
    }
    formData.append("role_template_id", newUser.value.role_template_id);
    formData.append("is_restricted", newUser.value.is_restricted ? "true" : "false");
    formData.append("allowed_containers", newUser.value.allowed_containers || ".*");
    if (newUser.value.team_id) {
      formData.append("team_id", newUser.value.team_id);
    }
    formData.append("is_admin", newUser.value.is_admin ? "true" : "false");

    const res = await apiFetch("/api/admin/users", {
      method: "POST",
      body: formData,
    });

    if (res.ok) {
      const data = await res.json().catch(() => null);
      const wasInvite = newUser.value.authMethod === "invite";
      isProcessing.value = false;
      closeAllModals();
      newUser.value = emptyNewUser();
      page.value = 1;
      fetchStaff();
      if (wasInvite && data?.invite_url) {
        // No SMTP server is configured, so the administrator has to pass the link on.
        inviteLink.value = data.invite_url;
        showInviteModal.value = true;
      } else {
        showToast("Success", wasInvite ? "Invitation sent" : "User created successfully", "success");
      }
    } else {
      createError.value = await getAPIError(res, "Could not create user");
    }
  } catch {
    createError.value = "A network error occurred. Please try again.";
  } finally {
    isProcessing.value = false;
  }
};

const copyInviteLink = async () => {
  try {
    await navigator.clipboard.writeText(inviteLink.value);
    showToast("Copied", "Invite link copied to the clipboard", "success");
  } catch {
    showToast("Error", "Could not copy. Select the link and copy it manually.", "error");
  }
};

// toggleUserStatus flips a user's is_active flag (enable/disable account
// without deleting it). Disabling signs the user out everywhere, so it is confirmed first.
const toggleUserStatus = async (user) => {
  if (togglingUserId.value !== null) return;
  if (user.is_active) {
    const confirmed = await confirmDialog({
      title: `Disable ${user.username}?`,
      message: "They will be signed out of every session and will not be able to sign in until the account is enabled again.",
      confirmText: "Disable account",
      variant: "warning",
    });
    if (!confirmed) return;
  }
  togglingUserId.value = user.id;
  try {
    const formData = new FormData();
    formData.append("is_active", !user.is_active ? "true" : "false");

    const res = await apiFetch(`/api/admin/users/${encodeURIComponent(user.id)}/active`, {
      method: "PUT",
      body: formData,
    });
    if (res.ok) {
      user.is_active = !user.is_active;
      showToast(
        "Updated",
        `User ${user.is_active ? "enabled" : "disabled"}`,
        "success",
      );
    } else {
      showToast("Error", await getAPIError(res, "Failed to change the account status"), "error");
    }
  } catch {
    showToast("Error", "Network error while changing the account status", "error");
  } finally {
    togglingUserId.value = null;
  }
};

// openPermissions opens the edit-permissions modal with a deep copy of the
// target user so edits don't mutate the table until saved.
const openPermissions = (user) => {
  editingUser.value = JSON.parse(JSON.stringify(user));
  createError.value = "";
  showPermissionsModal.value = true;
  containersLoaded.value = false;
  if (editingUser.value.is_restricted_access) fetchRunningContainers();
};

// openResetPassword stages a user for the admin password-reset modal.
const openResetPassword = (user) => {
  resetTargetUser.value = user;
  resetPassword.value = "";
  resetError.value = "";
  showResetModal.value = true;
};

// confirmResetPassword submits the admin-initiated password reset for the
// staged user.
const confirmResetPassword = async () => {
  if (isProcessing.value || !resetTargetUser.value) return;
  if (resetPassword.value.length < 8) {
    resetError.value = "Password must be at least 8 characters.";
    return;
  }
  if (resetPassword.value.length > 128) {
    resetError.value = "Password must not exceed 128 characters.";
    return;
  }
  resetError.value = "";

  isProcessing.value = true;
  try {
    const formData = new FormData();
    formData.append("password", resetPassword.value);

    const res = await apiFetch(
      `/api/admin/users/${encodeURIComponent(resetTargetUser.value.id)}/password`,
      {
        method: "PUT",
        body: formData,
      },
    );

    if (res.ok) {
      showToast("Success", "Password reset successfully", "success");
      isProcessing.value = false;
      closeAllModals();
      fetchStaff();
    } else {
      resetError.value = await getAPIError(res, "Failed to reset password");
    }
  } catch {
    resetError.value = "Network error. Please try again.";
  } finally {
    isProcessing.value = false;
  }
};

// openResetMfa stages a user for admin MFA reset confirmation.
const openResetMfa = (user) => {
  identityActionUser.value = user;
  showResetMfaModal.value = true;
};

// confirmResetMfa removes the staged user's 2FA enrolment and recovery codes.
const confirmResetMfa = async () => {
  if (!identityActionUser.value || isProcessing.value) return;
  isProcessing.value = true;
  try {
    const res = await apiFetch(`/api/admin/users/${encodeURIComponent(identityActionUser.value.id)}/mfa/reset`, {
      method: "POST",
    });
    if (res.ok) {
      showToast("2FA Reset", `Two-factor authentication reset for ${identityActionUser.value.username}`, "success");
      isProcessing.value = false;
      closeAllModals();
      fetchStaff();
    } else {
      showToast("Error", await getAPIError(res, "Failed to reset 2FA"), "error");
    }
  } catch {
    showToast("Error", "Network error", "error");
  } finally {
    isProcessing.value = false;
  }
};

// openRevokeSessions stages a user for admin session revocation confirmation.
const openRevokeSessions = (user) => {
  identityActionUser.value = user;
  revokeIncludeTokens.value = false;
  showRevokeSessionsModal.value = true;
};

// confirmRevokeSessions revokes all active sessions (and optionally PATs) for the staged user.
const confirmRevokeSessions = async () => {
  if (!identityActionUser.value || isProcessing.value) return;
  isProcessing.value = true;
  try {
    const suffix = revokeIncludeTokens.value ? "?include_tokens=true" : "";
    const res = await apiFetch(`/api/admin/users/${encodeURIComponent(identityActionUser.value.id)}/sessions${suffix}`, {
      method: "DELETE",
    });
    if (res.ok) {
      showToast("Sessions Revoked", `${identityActionUser.value.username} was signed out everywhere`, "success");
      isProcessing.value = false;
      closeAllModals();
      fetchStaff();
    } else {
      showToast("Error", await getAPIError(res, "Failed to revoke sessions"), "error");
    }
  } catch {
    showToast("Error", "Network error", "error");
  } finally {
    isProcessing.value = false;
  }
};

// updatePermissions saves the edited user's permission flags, restricted-
// access setting, and team assignment (team membership overrides individual
// permission flags server-side, so they're force-set to false when a team is chosen).
const updatePermissions = async () => {
  if (isProcessing.value) return;
  createError.value = "";
  isProcessing.value = true;
  try {
    const formData = new FormData();
    
    permissionModules.value.forEach(mod => {
      mod.actions.forEach(action => {
        const val = editingUser.value.team_id ? false : !!editingUser.value[action.field];
        formData.append(action.field, val ? "true" : "false");
      });
    });

    formData.append("is_restricted_access", editingUser.value.is_restricted_access ? "true" : "false");
    formData.append("allowed_containers", (editingUser.value.allowed_containers || "").trim() || ".*");
    formData.append("team_id", editingUser.value.team_id || "null");

    const res = await apiFetch(
      `/api/admin/users/${encodeURIComponent(editingUser.value.id)}/permissions`,
      {
        method: "PUT",
        body: formData,
      },
    );
    if (res.ok) {
      showToast("Success", "Permissions updated", "success");
      isProcessing.value = false;
      closeAllModals();
      fetchStaff();
    } else {
      createError.value = await getAPIError(res, "Failed to update permissions");
    }
  } catch {
    createError.value = "Network error. Please try again.";
  } finally {
    isProcessing.value = false;
  }
};

// openDeleteConfirm stages a user for the delete-confirmation modal.
const openDeleteConfirm = (user) => {
  userToDelete.value = user;
  showDeleteModal.value = true;
};

// confirmDelete permanently removes the staged user's account.
const confirmDelete = async () => {
  if (!userToDelete.value || isProcessing.value) return;
  isProcessing.value = true;
  try {
    const res = await apiFetch(`/api/admin/users/${encodeURIComponent(userToDelete.value.id)}`, {
      method: "DELETE",
    });
    if (res.ok) {
      showToast("Deleted", "User account removed", "success");
      isProcessing.value = false;
      closeAllModals();
      fetchStaff();
    } else {
      showToast("Error", await getAPIError(res, "Failed to delete the user"), "error");
    }
  } catch {
    showToast("Error", "Network error while deleting the user", "error");
  } finally {
    isProcessing.value = false;
  }
};

const openCreateModal = () => {
  newUser.value = emptyNewUser();
  createError.value = "";
  showCreateModal.value = true;
  containersLoaded.value = false;
};

const modalOpen = computed(() => showCreateModal.value || showPermissionsModal.value);
const editDialogRef = ref(null);
const deleteDialogRef = ref(null);
const resetDialogRef = ref(null);
const mfaDialogRef = ref(null);
const revokeDialogRef = ref(null);
const inviteDialogRef = ref(null);
const editModalA11y = useModalA11y(modalOpen, editDialogRef, { onClose: closeAllModals });
const deleteModalA11y = useModalA11y(showDeleteModal, deleteDialogRef, { onClose: closeAllModals, initialFocus: ".modal-btn.cancel" });
const resetModalA11y = useModalA11y(showResetModal, resetDialogRef, { onClose: closeAllModals });
const mfaModalA11y = useModalA11y(showResetMfaModal, mfaDialogRef, { onClose: closeAllModals, initialFocus: ".modal-btn.cancel" });
const revokeModalA11y = useModalA11y(showRevokeSessionsModal, revokeDialogRef, { onClose: closeAllModals, initialFocus: ".modal-btn.cancel" });
const inviteModalA11y = useModalA11y(showInviteModal, inviteDialogRef, { onClose: closeAllModals });

defineExpose({ openCreateModal });
onMounted(() => {
  fetchStaff();
  fetchRoleTemplates();
  fetchTeams();
});
onUnmounted(() => {
  unmounted = true;
  clearTimeout(patternBlurTimer);
});</script>

<style scoped>
/* Table Container & Centered Empty State */
.premium-table-container {
  display: flex;
  flex-direction: column;
}

.premium-table {
  width: 100%;
  flex: 1;
}

.empty-state-wrapper {
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 5rem 0;
  min-height: 350px;
}

.empty-state-content {
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
}

.empty-icon-box {
  width: 80px;
  height: 80px;
  background: var(--bg-input);
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--text-mute);
  opacity: 0.6;
  margin-bottom: 1.5rem;
  border: 1px dashed var(--border);
}

.empty-icon-box svg {
  width: 40px;
  height: 40px;
}
.empty-title {
  font-size: 1.25rem;
  font-weight: 800;
  color: var(--text-main);
  margin-bottom: 0.5rem;
}
.empty-text {
  font-size: 0.9rem;
  color: var(--text-mute);
  max-width: 280px;
  line-height: 1.6;
}

/* Premium Toggle Switch */
.premium-toggle {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  cursor: pointer;
  user-select: none;
  transition: all 0.2s;
}

.premium-toggle.disabled {
  cursor: not-allowed;
  opacity: 0.5;
}

.premium-toggle:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 3px;
  border-radius: 20px;
}

.toggle-rail {
  width: 36px;
  height: 20px;
  background: var(--bg-input);
  border: 1px solid var(--border);
  border-radius: 20px;
  position: relative;
  transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
}

.premium-toggle.active .toggle-rail {
  background: var(--success);
  border-color: var(--success);
  box-shadow: 0 0 12px rgba(16, 185, 129, 0.2);
}

.toggle-handle {
  width: 14px;
  height: 14px;
  background: #fff;
  border-radius: 50%;
  position: absolute;
  top: 2px;
  left: 2px;
  transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
  box-shadow: 0 2px 4px rgba(0, 0, 0, 0.2);
}

.premium-toggle.active .toggle-handle {
  transform: translateX(16px);
}

.status-label {
  font-size: 0.8rem;
  font-weight: 800;
  color: var(--text-mute);
  text-transform: uppercase;
  letter-spacing: 0.02em;
}

.premium-toggle.active .status-label {
  color: var(--success);
}

.hint-text {
  font-size: 0.75rem;
  color: var(--text-mute);
  font-weight: 500;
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

.mini-modal {
  max-width: 400px;
}

/* Header */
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

.close-btn:active {
  transform: scale(0.96);
}

.header-content {
  display: flex;
  gap: 1.25rem;
  align-items: center;
}
.header-icon {
  width: 48px;
  height: 48px;
  background: var(--bg-subtle);
  color: var(--accent);
  border-radius: 14px;
  display: flex;
  align-items: center;
  justify-content: center;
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

/* Body */
.modal-card-body {
  padding: 2rem;
  overflow-y: auto;
  flex: 1;
  min-height: 0;
}
.form-grid.dual {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 1.5rem;
  margin-bottom: 2rem;
}
.label-caps {
  display: block;
  font-family: var(--font-main);
  text-transform: uppercase;
  font-size: 0.68rem;
  font-weight: 800;
  letter-spacing: 0.06em;
  color: var(--text-mute);
  margin-bottom: 0.5rem;
}

.label-caps-inline {
  display: inline-block;
  margin-bottom: 0;
}

.perm-section {
  margin-bottom: 1.35rem;
}

.perm-section:last-child {
  margin-bottom: 0;
}

.perm-section-compact {
  margin-top: 0.25rem;
}

.control-text {
  font-family: var(--font-main);
  font-size: 0.78rem;
  font-weight: 700;
  color: var(--text-dim);
}

.premium-input {
  width: 100%;
  background: var(--bg-input);
  border: 2px solid var(--border);
  border-radius: 12px;
  padding: 0.75rem 1rem;
  font-family: var(--font-main);
  font-size: 0.85rem;
  font-weight: 600;
  color: var(--text-main);
  transition: all 0.2s;
}
.premium-input:focus {
  outline: none;
  border-color: var(--accent);
}

/* Visibility Selection */
.access-toggle-container {
  display: grid;
  grid-template-columns: 1fr 1fr;
  background: var(--bg-input);
  padding: 0.4rem;
  border-radius: 16px;
  gap: 0.4rem;
}

.access-choice {
  border: none;
  background: transparent;
  padding: 0.65rem 0.75rem;
  border-radius: 12px;
  font-family: var(--font-main);
  font-size: 0.78rem;
  font-weight: 700;
  color: var(--text-dim);
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 0.6rem;
  transition: 0.2s;
}

.access-choice.active {
  background: var(--bg-card);
  color: var(--accent);
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
}
.access-choice .dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
}

.pattern-box {
  margin-top: 1.25rem;
  padding: 1.25rem;
  background: var(--bg-subtle);
  border-radius: 16px;
  border: 1px dashed var(--border);
}

.pattern-input-wrap {
  position: relative;
}

.pattern-suggestions {
  position: absolute;
  top: calc(100% + 0.35rem);
  left: 0;
  right: 0;
  z-index: 20;
  margin: 0;
  padding: 0.35rem;
  list-style: none;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 12px;
  box-shadow: 0 12px 28px -8px var(--shadow);
  max-height: 220px;
  overflow-y: auto;
}

.pattern-suggestion-btn {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 0.55rem;
  padding: 0.55rem 0.65rem;
  border: none;
  border-radius: 8px;
  background: transparent;
  font-family: var(--font-main);
  color: var(--text-main);
  font-size: 0.78rem;
  font-weight: 600;
  text-align: left;
  cursor: pointer;
  transition: background 0.15s ease;
}

.pattern-suggestion-btn:hover {
  background: var(--bg-subtle);
}

.suggestion-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--success);
  box-shadow: 0 0 6px rgba(var(--success-rgb), 0.45);
  flex-shrink: 0;
}

.pattern-fleet-head {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-wrap: wrap;
  margin-bottom: 0.45rem;
}

.pattern-fleet-count {
  font-family: var(--font-main);
  font-size: 0.62rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  color: var(--success);
  padding: 0.12rem 0.45rem;
  border-radius: 999px;
  background: rgba(var(--success-rgb), 0.1);
  border: 1px solid rgba(var(--success-rgb), 0.18);
}

.pattern-fleet-toggle {
  margin-left: auto;
  border: none;
  background: transparent;
  font-family: var(--font-main);
  color: var(--accent);
  font-size: 0.68rem;
  font-weight: 700;
  cursor: pointer;
  padding: 0.15rem 0.25rem;
}

.pattern-fleet-toggle:hover {
  text-decoration: underline;
}

.pattern-fleet-hint,
.pattern-fleet-empty,
.pattern-fleet-all-added {
  font-family: var(--font-main);
  font-size: 0.72rem;
  font-weight: 500;
  color: var(--text-mute);
  line-height: 1.4;
}

.pattern-fleet-hint {
  margin: 0 0 0.35rem;
}

.pattern-fleet-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
}

.pattern-fleet-chips.scrollable {
  max-height: 5.5rem;
  overflow-y: auto;
  padding: 0.35rem;
  border-radius: 10px;
  background: var(--bg-input);
  border: 1px solid var(--border);
}

.pattern-fleet-all-added {
  font-style: italic;
}

.pattern-fleet-chip {
  border: 1px solid rgba(var(--success-rgb), 0.22);
  background: rgba(var(--success-rgb), 0.08);
  color: var(--success);
  font-family: var(--font-main);
  font-size: 0.72rem;
  font-weight: 700;
  padding: 0.22rem 0.55rem;
  border-radius: 999px;
  cursor: pointer;
  transition: background 0.15s ease, border-color 0.15s ease;
}

.pattern-fleet-chip:hover {
  background: rgba(var(--success-rgb), 0.14);
  border-color: rgba(var(--success-rgb), 0.35);
}

.pattern-fleet-empty {
  margin: 0;
}

/* Rights Grid */
.modern-rights-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0.45rem;
}

.right-card {
  cursor: pointer;
}

.right-card {
  position: relative;
}

.right-card input {
  position: absolute;
  opacity: 0;
  width: 1px;
  height: 1px;
  pointer-events: none;
}

.right-card:focus-within .right-card-content {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}

.right-card-content {
  padding: 0.45rem 0.6rem;
  background: var(--bg-input);
  border: 1px solid var(--border);
  border-radius: 10px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.45rem;
  min-height: 0;
}

.right-label {
  font-family: var(--font-main);
  font-size: 0.78rem;
  font-weight: 700;
  color: var(--text-dim);
}

.right-card.checked .right-label {
  color: var(--accent);
}

.right-card.checked .right-card-content {
  border-color: var(--accent);
  background: rgba(var(--accent-rgb), 0.05);
}

.custom-check {
  width: 14px;
  height: 14px;
  border-radius: 4px;
  border: 1.5px solid var(--border);
  flex-shrink: 0;
}

.right-card.checked .custom-check {
  background: var(--accent);
  border-color: var(--accent);
}

/* Footer */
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
  border: none;
  padding: 0.8rem 1.5rem;
  border-radius: 12px;
  font-weight: 700;
  cursor: pointer;
}
.btn-secondary {
  background: var(--bg-subtle);
  color: var(--text-main);
  border: none;
  padding: 0.8rem 1.5rem;
  border-radius: 12px;
  font-weight: 700;
  cursor: pointer;
}
.btn-danger {
  background: var(--stop);
  color: white;
  border: none;
  padding: 0.8rem 1.5rem;
  border-radius: 12px;
  font-weight: 700;
  cursor: pointer;
}

/* Warning Icon */
.warning-icon-wrapper {
  width: 64px;
  height: 64px;
  background: rgba(239, 68, 68, 0.1);
  color: var(--stop);
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  margin: 0 auto;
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

.action-group {
  display: flex;
  gap: 0.5rem;
}

.icon-btn:disabled {
  opacity: 0.35;
  cursor: not-allowed;
  pointer-events: none;
}

.perm-tags {
  display: flex;
  gap: 0.5rem;
}
.perm-tags span {
  padding: 0.2rem 0.6rem;
  border-radius: 6px;
  font-size: 0.7rem;
}

.perm-tags .tag-start {
  background: var(--success);
  color: white;
}
.perm-tags .tag-stop {
  background: var(--stop);
  color: white;
}
.perm-tags .tag-restart {
  background: var(--accent);
  color: white;
}
.perm-tags .tag-delete {
  background: var(--stop);
  color: white;
}

/* Transitions */
.modal-bounce-enter-active {
  animation: bounce 0.4s cubic-bezier(0.34, 1.56, 0.64, 1);
}
@keyframes bounce {
  from {
    opacity: 0;
    transform: scale(0.9);
  }
  to {
    opacity: 1;
    transform: scale(1);
  }
}

@media (max-width: 850px) {
  .premium-table thead {
    display: none;
  }
  .premium-table, .premium-table tbody, .premium-table tr, .premium-table td {
    display: block;
    width: 100%;
    min-width: 0; /* overrides the global .premium-table min-width: 800px floor */
  }
  .premium-table-container {
    background: transparent;
    border: none;
    box-shadow: none;
    min-height: auto;
  }
  .premium-table tbody tr {
    margin-bottom: 1.25rem;
    padding: 1.25rem;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 20px;
    box-shadow: 0 4px 15px rgba(0, 0, 0, 0.1);
  }
  .premium-table tbody tr td {
    padding: 0.6rem 0;
    border: none;
    text-align: left !important;
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
  }
  .premium-table tbody tr td::before {
    content: attr(data-label);
    display: block;
    font-size: 0.65rem;
    font-weight: 800;
    color: var(--text-mute);
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .action-group {
    justify-content: flex-start !important;
    margin-top: 0.5rem;
    gap: 0.75rem;
    flex-direction: row !important;
  }
  .perm-tags {
    flex-wrap: wrap;
  }
  .form-grid.dual,
  .form-row.dual {
    grid-template-columns: 1fr;
  }
  .role-columns {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 480px) {
  .premium-table tbody tr {
    padding: 1rem;
    margin-bottom: 1rem;
    border-radius: 16px;
  }
  .modal-card {
    padding: 1.25rem;
    border-radius: 20px;
  }
  .modal-title {
    font-size: 1.25rem;
  }
  .form-grid.dual {
    grid-template-columns: 1fr;
    gap: 1rem;
  }
  .modal-card-header, .modal-card-body, .modal-card-footer {
    padding: 1rem 1.25rem;
  }
  .modern-rights-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
.pattern-examples {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
  padding: 0.75rem;
  background: var(--bg-subtle);
  border-radius: 12px;
  border: 1px solid var(--border);
}

.example-item {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.tag {
  font-family: var(--font-mono);
  font-size: 0.68rem;
  font-weight: 700;
  background: var(--accent-soft);
  color: var(--accent);
  padding: 0.15rem 0.4rem;
  border-radius: 6px;
  border: 1px solid rgba(var(--accent-rgb), 0.2);
  min-width: 80px;
  text-align: center;
}

.desc {
  font-family: var(--font-main);
  font-size: 0.72rem;
  color: var(--text-mute);
  font-weight: 500;
}

.user-error,
.form-error {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  color: var(--error);
  font-size: 0.85rem;
  font-weight: 600;
  overflow-wrap: anywhere;
}

.user-error {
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

.user-pagination {
  display: flex;
  align-items: center;
  justify-content: center;
  flex-wrap: wrap;
  gap: 1rem;
  margin-top: 1rem;
}

.user-page-info {
  font-size: 0.8rem;
  font-weight: 700;
  color: var(--text-mute);
}

.invite-link {
  margin-top: 1rem;
  font-family: var(--font-mono);
  font-size: 0.75rem;
}

.btn-primary:disabled,
.btn-secondary:disabled,
.modal-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
  transform: none;
}

@media (max-width: 640px) {
  .modal-card-footer {
    flex-wrap: wrap;
  }
}
</style>
