<template>
  <div class="file-explorer-container glass-panel">
    <div class="explorer-header">
      <div class="explorer-title">
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
          <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"></path>
        </svg>
        <h3>In-Browser File Explorer</h3>
        <span class="badge badge-dim mini path-badge">{{ currentPath }}</span>
      </div>

      <div class="explorer-actions">
        <button type="button" class="btn btn-secondary btn-sm" @click="fetchFiles" :disabled="loading" title="Refresh files">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5" :class="{ spinning: loading }" aria-hidden="true">
            <polyline points="23 4 23 10 17 10"></polyline>
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path>
          </svg>
          Refresh
        </button>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          :disabled="uploading"
          title="Upload file into current directory"
          @click="uploadInput?.click()"
        >
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
            <polyline points="17 8 12 3 7 8"></polyline>
            <line x1="12" y1="3" x2="12" y2="15"></line>
          </svg>
          {{ uploading ? 'Uploading...' : 'Upload' }}
        </button>
        <input ref="uploadInput" type="file" class="sr-only" tabindex="-1" aria-label="Choose a file to upload" @change="handleFileUpload" />
      </div>
    </div>

    <!-- Breadcrumb navigation -->
    <nav class="breadcrumbs-bar" aria-label="Current directory">
      <button type="button" class="breadcrumb-chip" @click="navigateTo('/')">/ (root)</button>
      <template v-for="(seg, idx) in pathSegments" :key="idx">
        <span class="breadcrumb-separator" aria-hidden="true">/</span>
        <button type="button" class="breadcrumb-chip" @click="navigateToSegment(idx)">{{ seg }}</button>
      </template>
    </nav>

    <div v-if="error" class="explorer-error" role="alert">
      <span>{{ error }}</span>
      <button type="button" class="btn btn-secondary btn-sm" @click="fetchFiles">Retry</button>
    </div>

    <!-- File listing table -->
    <div class="explorer-body">
      <div v-if="loading" class="loading-state mini" role="status" aria-label="Loading files">
        <div class="spinner"></div>
      </div>

      <div v-else-if="files.length > 0 || currentPath !== '/'" class="files-table-wrapper">
        <table class="files-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Size</th>
              <th>Mode</th>
              <th>Modified</th>
              <th class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="currentPath !== '/'" class="parent-dir-row" @click="navigateUp">
              <td colspan="5">
                <button type="button" class="name-btn" @click.stop="navigateUp">
                  <span class="file-icon" aria-hidden="true">📁</span>
                  <strong>.. (Parent Directory)</strong>
                </button>
              </td>
            </tr>
            <tr
              v-for="item in files"
              :key="item.path || item.name"
              class="file-row"
              @click="handleItemClick(item)"
            >
              <td class="file-name-cell">
                <button type="button" class="name-btn" @click.stop="handleItemClick(item)">
                  <span class="file-icon" aria-hidden="true">{{ item.is_dir ? '📁' : '📄' }}</span>
                  <span :class="['name-text', { 'is-directory': item.is_dir }]">
                    {{ item.name }}
                  </span>
                </button>
              </td>
              <td class="file-size-cell">{{ item.is_dir ? '—' : formatBytes(item.size) }}</td>
              <td class="file-mode-cell mono">{{ item.mode }}</td>
              <td class="file-time-cell">{{ item.mod_time || '—' }}</td>
              <td class="file-actions-cell text-right" @click.stop>
                <template v-if="!item.is_dir">
                  <button
                    type="button"
                    class="action-btn-sm"
                    @click="openFileEditor(item)"
                    title="View & Edit File"
                    :aria-label="`View or edit ${item.name}`"
                  >
                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
                      <path d="M12 20h9"></path>
                      <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"></path>
                    </svg>
                  </button>
                  <button
                    type="button"
                    class="action-btn-sm"
                    :disabled="downloadingPath === item.path"
                    @click="downloadFile(item)"
                    title="Download File (as .tar archive)"
                    :aria-label="`Download ${item.name}`"
                  >
                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true">
                      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
                      <polyline points="7 10 12 15 17 10"></polyline>
                      <line x1="12" y1="15" x2="12" y2="3"></line>
                    </svg>
                  </button>
                </template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-else-if="!error" class="empty-files">
        <p>Directory is empty.</p>
      </div>
    </div>

    <!-- File Editor Modal -->
    <Teleport to="body">
      <div v-if="editorModal.open" class="modal-overlay" role="presentation" @click.self="requestCloseEditor" @keydown="handleEditorKeydown">
        <div ref="editorDialogRef" class="modal-content shadow-2xl file-editor-modal" role="dialog" aria-modal="true" aria-labelledby="file-editor-title" tabindex="-1">
          <div class="modal-header">
            <div class="file-title-info">
              <span class="file-icon" aria-hidden="true">📄</span>
              <h3 id="file-editor-title">{{ editorModal.filePath }}</h3>
            </div>
            <button type="button" class="close-btn" aria-label="Close" @click="requestCloseEditor">✕</button>
          </div>
          <div v-if="editorWarning" class="editor-warning" role="alert">{{ editorWarning }}</div>
          <div class="modal-body file-editor-body">
            <div v-if="editorModal.loading" class="loading-state" role="status" aria-label="Loading file">
              <div class="spinner"></div>
            </div>
            <textarea
              v-else
              ref="editorTextareaRef"
              v-model="editorModal.content"
              class="file-textarea"
              spellcheck="false"
              aria-label="File content"
              :readonly="!editorModal.editable"
            ></textarea>
          </div>
          <div class="modal-actions">
            <button type="button" class="modal-btn cancel" @click="requestCloseEditor" :disabled="editorModal.saving">
              {{ editorModal.editable ? 'Cancel' : 'Close' }}
            </button>
            <button
              v-if="editorModal.editable"
              type="button"
              class="modal-btn confirm primary"
              @click="saveFileContent"
              :disabled="editorModal.saving || editorModal.loading || !isDirty"
            >
              {{ editorModal.saving ? 'Saving...' : 'Save File' }}
            </button>
          </div>
        </div>
      </div>
    </Teleport>
  </div>
</template>

<script setup>
import { ref, computed, nextTick, onMounted, onUnmounted, watch } from "vue";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { showToast } from "../utils/sharedState";
import { confirmDialog } from "./ui/useConfirm.js";
import { t } from "../i18n/index.js";

const props = defineProps({
  containerId: {
    type: String,
    required: true
  }
});

// Mirrors the backend limits (container_files_authz.go).
const MAX_EDIT_BYTES = 2 * 1024 * 1024;
const MAX_UPLOAD_BYTES = 100 * 1024 * 1024;

const currentPath = ref("/");
const files = ref([]);
const loading = ref(false);
const error = ref("");
const uploading = ref(false);
const uploadInput = ref(null);
const downloadingPath = ref("");
const editorDialogRef = ref(null);
const editorTextareaRef = ref(null);

const editorModal = ref({
  open: false,
  filePath: "",
  content: "",
  original: "",
  loading: false,
  saving: false,
  editable: false,
  warning: ""
});

let listSequence = 0;
let openSequence = 0;
let unmounted = false;
let previousActiveElement = null;

const containerBase = computed(() => `/api/containers/${encodeURIComponent(props.containerId)}`);

const pathSegments = computed(() => {
  return currentPath.value.split("/").filter(Boolean);
});

const isDirty = computed(() => editorModal.value.content !== editorModal.value.original);
const editorWarning = computed(() => editorModal.value.warning);

const formatBytes = (bytes) => {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(k)), sizes.length - 1);
  return parseFloat((n / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
};

const fetchFiles = async () => {
  const seq = ++listSequence;
  const requestedPath = currentPath.value;
  loading.value = true;
  error.value = "";
  try {
    const res = await apiFetch(`${containerBase.value}/files?path=${encodeURIComponent(requestedPath)}`);
    if (seq !== listSequence || unmounted) return;
    if (res.ok) {
      const data = await res.json();
      files.value = Array.isArray(data?.entries) ? data.entries : [];
    } else {
      files.value = [];
      error.value = await getAPIError(res, `Could not list ${requestedPath} (HTTP ${res.status}).`);
    }
  } catch {
    if (seq !== listSequence || unmounted) return;
    files.value = [];
    error.value = "Could not reach the server to list files.";
  } finally {
    if (seq === listSequence) loading.value = false;
  }
};

const navigateTo = (path) => {
  currentPath.value = path;
  fetchFiles();
};

const navigateToSegment = (idx) => {
  const parts = pathSegments.value.slice(0, idx + 1);
  navigateTo("/" + parts.join("/"));
};

const navigateUp = () => {
  const parts = pathSegments.value;
  navigateTo(parts.length <= 1 ? "/" : "/" + parts.slice(0, -1).join("/"));
};

const handleItemClick = (item) => {
  if (item.is_dir) {
    navigateTo(item.path);
  } else {
    openFileEditor(item);
  }
};

const closeEditor = () => {
  openSequence++;
  editorModal.value.open = false;
  const el = previousActiveElement;
  previousActiveElement = null;
  if (el && typeof el.focus === "function" && document.contains(el)) el.focus();
};

// requestCloseEditor asks before discarding unsaved edits.
const requestCloseEditor = async () => {
  if (editorModal.value.saving) return;
  if (editorModal.value.editable && isDirty.value) {
    const discard = await confirmDialog({
      title: "Discard changes?",
      message: `You have unsaved changes to ${editorModal.value.filePath}.`,
      confirmText: "Discard",
      variant: "warning"
    });
    if (!discard || !editorModal.value.open) return;
  }
  closeEditor();
};

const handleEditorKeydown = (e) => {
  if (e.key === "Escape") {
    e.preventDefault();
    requestCloseEditor();
    return;
  }
  if (e.key !== "Tab" || !editorDialogRef.value) return;
  const focusables = Array.from(
    editorDialogRef.value.querySelectorAll("button:not([disabled]), textarea")
  );
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (e.shiftKey && (document.activeElement === first || document.activeElement === editorDialogRef.value)) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
};

// Binary data comes back lossy (invalid UTF-8 turns into U+FFFD), so saving it would corrupt the file.
const looksBinary = (text) => text.includes("\u0000") || text.includes("\uFFFD");

const openFileEditor = async (item) => {
  const seq = ++openSequence;
  if (!editorModal.value.open) previousActiveElement = document.activeElement;
  editorModal.value = {
    open: true,
    filePath: item.path,
    content: "",
    original: "",
    loading: true,
    saving: false,
    editable: false,
    warning: ""
  };

  try {
    const res = await apiFetch(`${containerBase.value}/files/content?path=${encodeURIComponent(item.path)}`);
    if (seq !== openSequence || unmounted) return;
    if (!res.ok) {
      editorModal.value.warning = `${t("files.loadFailedWarning")} ${await getAPIError(res, "")}`.trim();
      return;
    }
    const data = await res.json();
    if (seq !== openSequence) return;
    const content = typeof data?.content === "string" ? data.content : "";
    editorModal.value.content = content;
    editorModal.value.original = content;
    if (data?.truncated || Number(data?.size) > MAX_EDIT_BYTES) {
      editorModal.value.warning = t("files.truncatedWarning", { size: formatBytes(data?.size) });
    } else if (looksBinary(content)) {
      editorModal.value.warning = t("files.binaryWarning");
    } else {
      editorModal.value.editable = true;
    }
  } catch {
    if (seq !== openSequence) return;
    editorModal.value.warning = t("files.loadFailedWarning");
  } finally {
    if (seq === openSequence) {
      editorModal.value.loading = false;
      await nextTick();
      (editorTextareaRef.value || editorDialogRef.value)?.focus();
    }
  }
};

const saveFileContent = async () => {
  if (!editorModal.value.editable || editorModal.value.saving) return;
  editorModal.value.saving = true;
  try {
    const res = await apiFetch(`${containerBase.value}/files/content`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        path: editorModal.value.filePath,
        content: editorModal.value.content
      })
    });
    if (res.ok) {
      showToast("File saved", editorModal.value.filePath, "success");
      editorModal.value.original = editorModal.value.content;
      closeEditor();
      await fetchFiles();
    } else {
      showToast("Save failed", await getAPIError(res, `HTTP ${res.status}`), "error");
    }
  } catch {
    showToast("Save failed", "Could not reach the server.", "error");
  } finally {
    editorModal.value.saving = false;
  }
};

// The download endpoint needs the Authorization header, so it is fetched and
// handed to the browser as a blob instead of opened as a plain link.
const downloadFile = async (item) => {
  if (downloadingPath.value) return;
  downloadingPath.value = item.path;
  try {
    const res = await apiFetch(`${containerBase.value}/files/download?path=${encodeURIComponent(item.path)}`);
    if (!res.ok) {
      showToast("Download failed", await getAPIError(res, `HTTP ${res.status}`), "error");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${item.name}.tar`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch {
    showToast("Download failed", "Could not reach the server.", "error");
  } finally {
    downloadingPath.value = "";
  }
};

const handleFileUpload = async (e) => {
  const input = e.target;
  const file = input.files?.[0];
  if (!file || uploading.value) return;
  if (file.size > MAX_UPLOAD_BYTES) {
    showToast("Upload failed", `${file.name} is larger than ${formatBytes(MAX_UPLOAD_BYTES)}.`, "error");
    input.value = "";
    return;
  }

  const formData = new FormData();
  formData.append("dir", currentPath.value);
  formData.append("file", file);

  uploading.value = true;
  try {
    const res = await apiFetch(`${containerBase.value}/files/upload`, {
      method: "POST",
      body: formData
    });
    if (res.ok) {
      showToast("Upload complete", `${file.name} was uploaded to ${currentPath.value}`, "success");
      await fetchFiles();
    } else {
      showToast("Upload failed", await getAPIError(res, `HTTP ${res.status}`), "error");
    }
  } catch {
    showToast("Upload failed", "Could not reach the server.", "error");
  } finally {
    uploading.value = false;
    input.value = "";
  }
};

watch(() => props.containerId, () => {
  currentPath.value = "/";
  files.value = [];
  closeEditor();
  fetchFiles();
});

onMounted(() => {
  fetchFiles();
});

onUnmounted(() => {
  unmounted = true;
  listSequence++;
  openSequence++;
});
</script>
<style scoped>
.file-explorer-container {
  padding: 1.25rem;
  border-radius: 12px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  margin-top: 1.5rem;
}

.explorer-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.75rem;
  margin-bottom: 0.75rem;
}

.explorer-title {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  min-width: 0;
}

.explorer-title h3 {
  margin: 0;
  font-size: 1.05rem;
}

.path-badge {
  max-width: 260px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.explorer-actions {
  display: flex;
  gap: 0.5rem;
}

.breadcrumbs-bar {
  display: flex;
  align-items: center;
  gap: 0.35rem;
  background: var(--bg-subtle);
  padding: 0.4rem 0.75rem;
  border-radius: 6px;
  margin-bottom: 1rem;
  overflow-x: auto;
  white-space: nowrap;
}

.breadcrumb-chip {
  background: transparent;
  border: none;
  color: var(--accent);
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
  padding: 0.15rem 0.3rem;
  border-radius: 4px;
}

.breadcrumb-chip:hover {
  background: var(--accent-soft);
}

.breadcrumb-separator {
  color: var(--text-mute);
  font-size: 0.8rem;
}

.explorer-error,
.editor-warning {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  padding: 0.6rem 0.85rem;
  margin-bottom: 0.75rem;
  border-radius: 8px;
  font-size: 0.85rem;
  overflow-wrap: anywhere;
}

.explorer-error {
  border: 1px solid var(--error);
  background: rgba(var(--error-rgb), 0.08);
  color: var(--error);
}

.editor-warning {
  margin: 0.75rem 0 0;
  border: 1px solid var(--warning);
  background: rgba(var(--warning-rgb), 0.1);
  color: var(--text-main);
}

.loading-state {
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 2rem;
  height: 100%;
}

.files-table-wrapper {
  overflow: auto;
  max-height: 450px;
}

.files-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
  text-align: left;
}

.files-table th {
  padding: 0.6rem 0.75rem;
  color: var(--text-mute);
  border-bottom: 1px solid var(--border);
  font-weight: 600;
  white-space: nowrap;
}

.files-table td {
  padding: 0.5rem 0.75rem;
  border-bottom: 1px solid var(--border-subtle);
  white-space: nowrap;
}

.file-row, .parent-dir-row {
  cursor: pointer;
  transition: background 0.15s ease;
}

.file-row:hover, .parent-dir-row:hover {
  background: var(--card-hover);
}

.name-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.6rem;
  max-width: 320px;
  text-align: left;
  color: inherit;
}

.name-text {
  overflow: hidden;
  text-overflow: ellipsis;
}

.file-icon {
  font-size: 1rem;
}

.name-text.is-directory {
  color: var(--accent);
  font-weight: 600;
}

.mono {
  font-family: var(--font-mono);
  font-size: 0.78rem;
}

.action-btn-sm {
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  color: var(--text-main);
  border-radius: 4px;
  padding: 0.25rem 0.4rem;
  cursor: pointer;
  margin-left: 0.3rem;
}

.action-btn-sm:hover:not(:disabled) {
  background: var(--accent-soft);
  border-color: var(--accent);
}

.action-btn-sm:disabled {
  opacity: 0.5;
  cursor: progress;
}

.file-editor-modal {
  max-width: 750px;
  display: flex;
  flex-direction: column;
}

.modal-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
}

.close-btn {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  color: var(--text-mute);
  flex-shrink: 0;
}

.close-btn:hover {
  background: var(--bg-subtle);
  color: var(--text-main);
}

.file-title-info {
  display: flex;
  align-items: center;
  gap: 0.6rem;
  min-width: 0;
}

.file-title-info h3 {
  margin: 0;
  font-size: 1rem;
  font-family: ui-monospace, monospace;
  overflow-wrap: anywhere;
}

.file-editor-body {
  height: min(450px, 55vh);
  padding: 0;
  margin-top: 0.75rem;
  border-radius: 8px;
  overflow: hidden;
}

.file-textarea {
  display: block;
  width: 100%;
  height: 100%;
  background: #0d1117;
  color: #e6edf3;
  border: none;
  padding: 1rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.85rem;
  line-height: 1.5;
  resize: none;
  outline: none;
  tab-size: 2;
  user-select: text;
}

.file-textarea[readonly] {
  opacity: 0.85;
}

.empty-files {
  padding: 2rem;
  text-align: center;
  color: var(--text-mute);
}

@media (max-width: 640px) {
  .file-explorer-container {
    padding: 1rem;
  }
  .file-mode-cell,
  .file-time-cell,
  .files-table th:nth-child(3),
  .files-table th:nth-child(4) {
    display: none;
  }
}
</style>