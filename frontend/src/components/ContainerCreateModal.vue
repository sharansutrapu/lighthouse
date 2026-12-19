<template>
  <div class="modal-overlay" role="presentation" @click.self="requestClose" @keydown="handleKeydown">
    <div
      ref="dialogRef"
      class="modal-content shadow-2xl wizard-modal animate-fade-in"
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-container-title"
      tabindex="-1"
    >
      <div class="modal-header">
        <div class="wizard-header-title">
          <div class="wizard-icon">
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.5">
              <polygon points="12 2 2 7 12 12 22 7 12 2"></polygon>
              <polyline points="2 17 12 22 22 17"></polyline>
              <polyline points="2 12 12 17 22 12"></polyline>
            </svg>
          </div>
          <div>
            <h3 id="create-container-title">Create Container</h3>
            <span class="wizard-sub">Deploy a workload directly without writing Compose files</span>
          </div>
        </div>
        <button type="button" class="close-btn" aria-label="Close" :disabled="submitting" @click="requestClose">✕</button>
      </div>

      <!-- Navigation Tabs -->
      <div class="wizard-tabs" role="tablist" aria-label="Container settings">
        <button
          v-for="tab in tabs"
          :key="tab.id"
          type="button"
          role="tab"
          :aria-selected="activeTab === tab.id ? 'true' : 'false'"
          :class="['wizard-tab', { active: activeTab === tab.id }]"
          @click="activeTab = tab.id"
        >
          {{ tab.label }}
        </button>
      </div>

      <div class="modal-body wizard-body">
        <!-- 1. Basics Tab -->
        <div v-show="activeTab === 'basics'" class="tab-pane">
          <div class="form-group">
            <label for="cc-name">Container Name *</label>
            <input
              id="cc-name"
              ref="nameInputRef"
              type="text"
              autocomplete="off"
              maxlength="128"
              v-model="form.name"
              placeholder="e.g. my-app-service"
              class="form-input"
            />
          </div>

          <div class="form-group">
            <label for="cc-image">Image *</label>
            <input
              id="cc-image"
              type="text"
              autocomplete="off"
              v-model="form.image"
              placeholder="e.g. nginx:alpine, redis:7-alpine, postgres:16"
              class="form-input"
            />
            <div class="quick-chips">
              <span class="chip-label">Quick select:</span>
              <button
                type="button"
                v-for="img in quickImages"
                :key="img"
                class="quick-chip"
                @click="form.image = img"
              >
                {{ img }}
              </button>
            </div>
          </div>

          <div class="form-group">
            <label for="cc-command">Command (Optional)</label>
            <input
              id="cc-command"
              type="text"
              autocomplete="off"
              v-model="form.command"
              placeholder="e.g. npm start or python app.py"
              class="form-input"
            />
          </div>
        </div>

        <!-- 2. Ports Tab -->
        <div v-show="activeTab === 'ports'" class="tab-pane">
          <p class="tab-help">Map host ports to internal container ports.</p>
          <div
            v-for="(port, idx) in form.ports"
            :key="idx"
            class="dynamic-row"
          >
            <input
              type="text"
              v-model="port.host"
              placeholder="Host (e.g. 8080)"
              aria-label="Host port"
              inputmode="numeric"
              class="form-input compact"
            />
            <span class="row-arrow">➔</span>
            <input
              type="text"
              v-model="port.container"
              placeholder="Container (e.g. 80)"
              aria-label="Container port"
              inputmode="numeric"
              class="form-input compact"
            />
            <select v-model="port.proto" class="form-input proto-select" aria-label="Protocol">
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <button
              type="button"
              class="action-btn danger mini"
              @click="removePort(idx)"
              title="Remove port"
              aria-label="Remove port mapping"
            >
              ✕
            </button>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" @click="addPort">
            + Add Port Mapping
          </button>
        </div>

        <!-- 3. Environment Tab -->
        <div v-show="activeTab === 'env'" class="tab-pane">
          <p class="tab-help">Provide environment variable key-value pairs for the container process.</p>
          <div
            v-for="(envItem, idx) in form.env"
            :key="idx"
            class="dynamic-row"
          >
            <input
              type="text"
              v-model="envItem.key"
              placeholder="KEY (e.g. NODE_ENV)"
              aria-label="Variable name"
              autocomplete="off"
              class="form-input compact"
            />
            <span class="row-equal">=</span>
            <input
              type="text"
              v-model="envItem.val"
              placeholder="VALUE (e.g. production)"
              aria-label="Variable value"
              autocomplete="off"
              class="form-input compact"
            />
            <button
              type="button"
              class="action-btn danger mini"
              @click="removeEnv(idx)"
              title="Remove variable"
              aria-label="Remove variable"
            >
              ✕
            </button>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" @click="addEnv">
            + Add Environment Variable
          </button>
        </div>

        <!-- 4. Volumes Tab -->
        <div v-show="activeTab === 'volumes'" class="tab-pane">
          <p class="tab-help">Mount host paths or named Docker volumes inside the container.</p>
          <div
            v-for="(vol, idx) in form.volumes"
            :key="idx"
            class="dynamic-row"
          >
            <input
              type="text"
              v-model="vol.host"
              placeholder="Host path or named volume"
              aria-label="Host path or named volume"
              autocomplete="off"
              class="form-input compact"
            />
            <span class="row-arrow">➔</span>
            <input
              type="text"
              v-model="vol.container"
              placeholder="Container mount point (e.g. /app/data)"
              aria-label="Container mount point"
              autocomplete="off"
              class="form-input compact"
            />
            <select v-model="vol.mode" class="form-input proto-select" aria-label="Mount mode">
              <option value="rw">Read/Write (rw)</option>
              <option value="ro">Read-Only (ro)</option>
            </select>
            <button
              type="button"
              class="action-btn danger mini"
              @click="removeVolume(idx)"
              title="Remove volume"
              aria-label="Remove volume mount"
            >
              ✕
            </button>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" @click="addVolume">
            + Add Volume Mount
          </button>
        </div>

        <!-- 5. Advanced / Resources Tab -->
        <div v-show="activeTab === 'advanced'" class="tab-pane">
          <div class="form-grid">
            <div class="form-group">
              <label for="cc-network">Network</label>
              <select id="cc-network" v-model="form.network" class="form-input">
                <option value="bridge">bridge (default)</option>
                <option value="host">host</option>
                <option value="none">none</option>
              </select>
            </div>
            <div class="form-group">
              <label for="cc-restart">Restart Policy</label>
              <select id="cc-restart" v-model="form.restart_policy" class="form-input">
                <option value="unless-stopped">Unless Stopped (Recommended)</option>
                <option value="always">Always</option>
                <option value="on-failure">On Failure</option>
                <option value="no">Do not restart (no)</option>
              </select>
            </div>
          </div>

          <div class="form-grid" style="margin-top: 1rem;">
            <div class="form-group">
              <label for="cc-memory">Memory Limit (MB)</label>
              <input
                id="cc-memory"
                type="number"
                min="0"
                step="1"
                v-model.number="form.memory_mb"
                placeholder="0 = Unlimited"
                class="form-input"
              />
            </div>
            <div class="form-group">
              <label for="cc-cpu">CPU Shares</label>
              <input
                id="cc-cpu"
                type="number"
                min="0"
                step="1"
                v-model.number="form.cpu_shares"
                placeholder="1024 = Default"
                class="form-input"
              />
            </div>
          </div>

          <div class="form-group" style="margin-top: 1.25rem;">
            <label class="checkbox-label" style="display: flex; align-items: center; gap: 0.6rem; cursor: pointer;">
              <input type="checkbox" v-model="form.start" />
              <span>Start container immediately upon creation</span>
            </label>
          </div>
        </div>

        <FeatureSlot name="container-create-policy" :context="{ form }" />
      </div>

      <p v-if="formError" class="create-error" role="alert">{{ formError }}</p>
      <div class="modal-actions">
        <button type="button" class="modal-btn cancel" @click="requestClose" :disabled="submitting">
          Cancel
        </button>
        <button
          type="button"
          class="modal-btn confirm primary"
          @click="submitCreate"
          :disabled="submitting || !form.name.trim() || !form.image.trim()"
        >
          {{ submitting ? 'Launching...' : 'Launch Container' }}
        </button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { nextTick, onMounted, onUnmounted, ref } from "vue";
import { apiFetch } from "../utils/apiFetch";
import { showToast } from "../utils/sharedState";
import FeatureSlot from "../features/FeatureSlot.vue";

const emit = defineEmits(["close", "created"]);

const activeTab = ref("basics");
const submitting = ref(false);
const formError = ref("");
const dialogRef = ref(null);
const nameInputRef = ref(null);
let previousActiveElement = null;

const tabs = [
  { id: "basics", label: "1. Basics" },
  { id: "ports", label: "2. Ports" },
  { id: "env", label: "3. Environment" },
  { id: "volumes", label: "4. Volumes" },
  { id: "advanced", label: "5. Limits & Network" }
];

const quickImages = [
  "nginx:alpine",
  "redis:7-alpine",
  "postgres:16-alpine",
  "node:20-alpine",
  "python:3.11-alpine"
];

const form = ref({
  name: "",
  image: "",
  command: "",
  ports: [],
  env: [],
  volumes: [],
  network: "bridge",
  restart_policy: "unless-stopped",
  memory_mb: 0,
  cpu_shares: 0,
  start: true
});

const addPort = () => {
  form.value.ports.push({ host: "", container: "", proto: "tcp" });
};
const removePort = (idx) => {
  form.value.ports.splice(idx, 1);
};

const addEnv = () => {
  form.value.env.push({ key: "", val: "" });
};
const removeEnv = (idx) => {
  form.value.env.splice(idx, 1);
};

const addVolume = () => {
  form.value.volumes.push({ host: "", container: "", mode: "rw" });
};
const removeVolume = (idx) => {
  form.value.volumes.splice(idx, 1);
};

// requestClose ignores close attempts while a create request is in flight so
// the result of the request is never lost.
const requestClose = () => {
  if (submitting.value) return;
  emit("close");
};

const handleKeydown = (e) => {
  if (e.key === "Escape") {
    e.preventDefault();
    requestClose();
    return;
  }
  if (e.key !== "Tab" || !dialogRef.value) return;
  const focusables = Array.from(
    dialogRef.value.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])',
    ),
  ).filter((el) => el.offsetParent !== null);
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (e.shiftKey && (document.activeElement === first || document.activeElement === dialogRef.value)) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  }
};

onMounted(async () => {
  previousActiveElement = document.activeElement;
  await nextTick();
  nameInputRef.value?.focus();
});

onUnmounted(() => {
  if (previousActiveElement && typeof previousActiveElement.focus === "function") {
    previousActiveElement.focus();
  }
});

const isPort = (value) => /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= 65535;
const isWholeNumber = (value) => Number.isInteger(value) && value >= 0;

// validateForm returns the first problem found as { tab, message }, or null.
const validateForm = () => {
  const f = form.value;
  const name = f.name.trim();
  if (!name) return { tab: "basics", message: "Container name is required." };
  if (/[\s/]/.test(name)) return { tab: "basics", message: "Container name must not contain spaces or slashes." };
  if (!f.image.trim()) return { tab: "basics", message: "Image is required." };
  for (const p of f.ports) {
    const host = String(p.host ?? "").trim();
    const ctr = String(p.container ?? "").trim();
    if (!host && !ctr) continue;
    if (!isPort(ctr)) return { tab: "ports", message: `Container port "${ctr}" must be a number between 1 and 65535.` };
    if (host && !isPort(host)) return { tab: "ports", message: `Host port "${host}" must be a number between 1 and 65535.` };
  }
  for (const e of f.env) {
    const key = String(e.key ?? "").trim();
    if (!key && !e.val) continue;
    if (!key) return { tab: "env", message: "Every environment variable needs a name." };
    if (/[=\s]/.test(key)) return { tab: "env", message: `Variable name "${key}" must not contain "=" or spaces.` };
  }
  for (const v of f.volumes) {
    const host = String(v.host ?? "").trim();
    const ctr = String(v.container ?? "").trim();
    if (!host && !ctr) continue;
    if (!host || !ctr) return { tab: "volumes", message: "Each volume mount needs both a host path/volume and a container path." };
    if (!ctr.startsWith("/")) return { tab: "volumes", message: `Container mount point "${ctr}" must be an absolute path.` };
  }
  const memory = f.memory_mb === "" || f.memory_mb == null ? 0 : f.memory_mb;
  const cpu = f.cpu_shares === "" || f.cpu_shares == null ? 0 : f.cpu_shares;
  if (!isWholeNumber(memory)) return { tab: "advanced", message: "Memory limit must be a whole number of MB (0 = unlimited)." };
  if (!isWholeNumber(cpu)) return { tab: "advanced", message: "CPU shares must be a whole number (0 = default)." };
  return null;
};

const submitCreate = async () => {
  if (submitting.value) return;
  formError.value = "";
  const problem = validateForm();
  if (problem) {
    activeTab.value = problem.tab;
    formError.value = problem.message;
    return;
  }
  submitting.value = true;

  // Format ports: ["8080:80/tcp"]
  const formattedPorts = form.value.ports
    .filter((p) => String(p.container ?? "").trim())
    .map((p) => {
      const ctr = String(p.container).trim();
      const host = String(p.host ?? "").trim();
      return host ? `${host}:${ctr}/${p.proto}` : `${ctr}/${p.proto}`;
    });

  // Format env: ["KEY=VAL"]
  const formattedEnv = form.value.env
    .filter((e) => String(e.key ?? "").trim())
    .map((e) => `${String(e.key).trim()}=${e.val ?? ""}`);

  // Format volumes: ["host:container:rw"]
  const formattedVolumes = form.value.volumes
    .filter((v) => String(v.host ?? "").trim() && String(v.container ?? "").trim())
    .map((v) => `${String(v.host).trim()}:${String(v.container).trim()}:${v.mode}`);

  const payload = {
    name: form.value.name.trim(),
    image: form.value.image.trim(),
    command: form.value.command.trim(),
    ports: formattedPorts,
    env: formattedEnv,
    volumes: formattedVolumes,
    network: form.value.network,
    restart_policy: form.value.restart_policy,
    memory_mb: form.value.memory_mb || 0,
    cpu_shares: form.value.cpu_shares || 0,
    start: form.value.start,
    ...(form.value.approval_id ? { approval_id: Number(form.value.approval_id) } : {})
  };

  try {
    const res = await apiFetch("/api/containers/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      if (data.error) {
        showToast("Container created", data.error, "error");
      } else {
        showToast("Container created", `${payload.name} was created.`, "success");
      }
      emit("created", data);
      emit("close");
    } else {
      formError.value = data.error || `Creation failed (HTTP ${res.status})`;
    }
  } catch {
    formError.value = "Network error while creating the container. Please try again.";
  } finally {
    submitting.value = false;
  }
};</script>

<style scoped>
.wizard-modal {
  width: 640px;
  max-width: 95vw;
}

.wizard-header-title {
  display: flex;
  gap: 0.75rem;
  align-items: center;
}

.wizard-icon {
  width: 38px;
  height: 38px;
  border-radius: 8px;
  background: rgba(59, 130, 246, 0.15);
  color: #3b82f6;
  display: flex;
  align-items: center;
  justify-content: center;
}

.wizard-header-title h3 {
  margin: 0;
  font-size: 1.15rem;
}

.wizard-sub {
  font-size: 0.75rem;
  color: var(--text-mute);
}

.wizard-tabs {
  display: flex;
  background: var(--bg-subtle);
  border-bottom: 1px solid var(--border);
  overflow-x: auto;
}

.wizard-tab {
  background: transparent;
  border: none;
  padding: 0.75rem 1rem;
  color: var(--text-mute);
  font-size: 0.82rem;
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  border-bottom: 2px solid transparent;
  transition: all 0.15s ease;
}

.wizard-tab.active {
  color: #38bdf8;
  border-bottom-color: #38bdf8;
  background: rgba(56, 189, 248, 0.05);
}

.wizard-body {
  padding: 1.25rem;
  min-height: 280px;
}

.tab-help {
  font-size: 0.8rem;
  color: var(--text-mute);
  margin-bottom: 1rem;
}

.quick-chips {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin-top: 0.5rem;
  flex-wrap: wrap;
}

.chip-label {
  font-size: 0.75rem;
  color: var(--text-mute);
}

.quick-chip {
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  color: var(--text-main);
  padding: 0.2rem 0.5rem;
  border-radius: 4px;
  font-size: 0.75rem;
  cursor: pointer;
}

.quick-chip:hover {
  background: rgba(59, 130, 246, 0.2);
  border-color: #3b82f6;
}

.dynamic-row {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin-bottom: 0.6rem;
}

.compact {
  flex: 1;
}

.proto-select {
  width: 90px;
}

.row-arrow, .row-equal {
  color: #64748b;
  font-weight: bold;
}

.form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 1rem;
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
  font-size: 1rem;
  flex-shrink: 0;
}

.close-btn:hover:not(:disabled) {
  background: var(--bg-subtle);
  color: var(--text-main);
}

.close-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.form-group {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
  margin-bottom: 1rem;
}

.form-group label {
  font-size: 0.75rem;
  font-weight: 700;
  color: var(--text-dim);
}

.action-btn.mini {
  width: 30px;
  height: 30px;
  flex-shrink: 0;
  border-radius: 8px;
  border: 1px solid var(--border);
  color: var(--text-mute);
}

.action-btn.danger:hover {
  color: var(--error);
  border-color: var(--error);
}

.create-error {
  margin: 0.75rem 0 0;
  padding: 0.6rem 0.85rem;
  border-radius: 8px;
  border: 1px solid var(--error);
  background: rgba(var(--error-rgb, 239, 68, 68), 0.1);
  color: var(--error);
  font-size: 0.85rem;
  overflow-wrap: anywhere;
}

@media (max-width: 560px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
  .dynamic-row {
    flex-wrap: wrap;
  }
  .dynamic-row .compact {
    flex: 1 1 100%;
  }
  .dynamic-row .row-arrow,
  .dynamic-row .row-equal {
    display: none;
  }
  .proto-select {
    flex: 1;
  }
}
</style>
