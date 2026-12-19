<template>
  <div class="modal-overlay" role="presentation" @click.self="requestClose" @keydown="handleKeydown">
    <div
      ref="dialogRef"
      class="modal-content shadow-2xl prune-modal animate-fade-in"
      role="dialog"
      aria-modal="true"
      aria-labelledby="disk-reclaim-title"
      :aria-busy="loading || pruning || previewing ? 'true' : 'false'"
      tabindex="-1"
    >
      <div class="modal-header">
        <div class="prune-title-wrapper">
          <div class="prune-icon">
            <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.5">
              <polyline points="3 6 5 6 21 6"></polyline>
              <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
              <line x1="10" y1="11" x2="10" y2="17"></line>
              <line x1="14" y1="11" x2="14" y2="17"></line>
            </svg>
          </div>
          <div>
            <h3 id="disk-reclaim-title">Disk Reclaim &amp; System Prune</h3>
            <span class="prune-sub">Safely clean up stopped containers, dangling images, and build cache</span>
          </div>
        </div>
        <button type="button" class="close-btn" aria-label="Close" :disabled="pruning" @click="requestClose">✕</button>
      </div>

      <div class="modal-body prune-body">
        <p v-if="previewNotice" class="sf-state sf-state-error" role="alert">{{ previewNotice }}</p>
        <div v-if="loading" class="loading-state" role="status">
          <div class="spinner"></div>
          <span>Analyzing host storage...</span>
        </div>

        <div v-else-if="dfError && !dfData" class="df-error" role="alert">
          <p>{{ dfError }}</p>
          <button type="button" class="modal-btn cancel" @click="fetchDF">Retry</button>
        </div>

        <PrunePreview
          v-else-if="step === 'preview' && preview"
          :preview="preview"
          v-model:acknowledged="acknowledged"
        />

        <template v-else-if="dfData">
          <!-- Total reclaimable banner -->
          <div class="total-reclaim-banner">
            <div class="banner-info">
              <span class="banner-lbl">Total Safe Reclaimable Space</span>
              <h2 class="banner-val">{{ formatBytes(dfData.total_reclaimable) }}</h2>
            </div>
            <div class="banner-layers">
              <span>Host Layer Cache: {{ formatBytes(dfData.layers_size) }}</span>
            </div>
          </div>

          <!-- Target Selection List -->
          <div class="targets-list">
            <!-- 1. Containers -->
            <label class="target-card" :class="{ selected: targets.containers }">
              <div class="target-left">
                <input type="checkbox" v-model="targets.containers" />
                <div class="target-text">
                  <strong>Stopped Containers</strong>
                  <span class="target-desc">{{ dfData.containers_count }} containers total</span>
                </div>
              </div>
              <span class="target-size">{{ formatBytes(dfData.containers_size) }}</span>
            </label>

            <!-- 2. Images -->
            <label class="target-card" :class="{ selected: targets.images }">
              <div class="target-left">
                <input type="checkbox" v-model="targets.images" />
                <div class="target-text">
                  <strong>Unused & Dangling Images</strong>
                  <span class="target-desc">{{ dfData.images_count }} images stored</span>
                </div>
              </div>
              <span class="target-size reclaimable">{{ formatBytes(dfData.images_reclaimable) }}</span>
            </label>

            <!-- 3. Volumes -->
            <label class="target-card" :class="{ selected: targets.volumes }">
              <div class="target-left">
                <input type="checkbox" v-model="targets.volumes" />
                <div class="target-text">
                  <strong>Unused Docker Volumes</strong>
                  <span class="target-desc">{{ dfData.volumes_count }} volumes mounted</span>
                </div>
              </div>
              <span class="target-size reclaimable">{{ formatBytes(dfData.volumes_reclaimable) }}</span>
            </label>

            <!-- 4. Build Cache -->
            <label class="target-card" :class="{ selected: targets.build_cache }">
              <div class="target-left">
                <input type="checkbox" v-model="targets.build_cache" />
                <div class="target-text">
                  <strong>Docker Build Cache</strong>
                  <span class="target-desc">{{ dfData.build_cache_count }} cache records</span>
                </div>
              </div>
              <span class="target-size reclaimable">{{ formatBytes(dfData.build_cache_reclaimable) }}</span>
            </label>
          </div>

          <!-- All images toggle -->
          <div class="all-images-toggle">
            <label class="all-images-label" :class="{ disabled: !targets.images }">
              <input type="checkbox" v-model="pruneAllImages" :disabled="!targets.images" />
              <span>Prune all unused images (not just dangling untagged images)</span>
            </label>
          </div>
        </template>
      </div>

      <div class="modal-actions">
        <button type="button" class="modal-btn cancel" @click="step === 'preview' ? backToSelection() : requestClose()" :disabled="pruning || previewing">
          {{ step === 'preview' ? 'Back' : 'Cancel' }}
        </button>
        <button
          v-if="step === 'preview'"
          type="button"
          class="modal-btn confirm error"
          @click="confirmCleanup"
          :disabled="pruning || !canConfirm"
        >
          {{ pruning ? 'Deleting...' : confirmLabel(preview) }}
        </button>
        <button
          v-else
          type="button"
          class="modal-btn confirm error"
          @click="startCleanup"
          :disabled="loading || !dfData || pruning || previewing || !hasAnyTargetSelected"
        >
          {{ previewing ? 'Checking what will be deleted...' : pruning ? 'Reclaiming Disk Space...' : 'Review What Will Be Deleted' }}
        </button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, nextTick, onMounted, onUnmounted } from "vue";
import { apiFetch, getAPIError } from "../utils/apiFetch";
import { api } from "../features/_shared/api.js";
import { showToast } from "../utils/sharedState";
import PrunePreview from "../features/safety/PrunePreview.vue";
import { previewQuery, runParams, runOutcome, confirmLabel, needsAcknowledgement } from "../features/safety/prune.js";

const emit = defineEmits(["close", "reclaimed"]);

const loading = ref(true);
const pruning = ref(false);
const dfData = ref(null);
const dfError = ref("");
const pruneAllImages = ref(false);
const dialogRef = ref(null);
let previousActiveElement = null;
let unmounted = false;

// "select" is the first screen; "preview" lists exactly what would be
// deleted and asks for a second confirmation.
const step = ref("select");
const previewing = ref(false);
const preview = ref(null);
const previewNotice = ref("");
const acknowledged = ref(false);

const targets = ref({
  containers: true,
  images: true,
  volumes: false,
  build_cache: true
});

const hasAnyTargetSelected = computed(() => {
  return (
    targets.value.containers ||
    targets.value.images ||
    targets.value.volumes ||
    targets.value.build_cache
  );
});

const canConfirm = computed(() => {
  const p = preview.value;
  return !!p && p.total_count > 0 && (!needsAcknowledgement(p) || acknowledged.value);
});

const formatBytes = (bytes) => {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(k)), sizes.length - 1);
  return parseFloat((n / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
};

// requestClose is ignored while a delete is running so its outcome is not lost.
const requestClose = () => {
  if (pruning.value) return;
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
    dialogRef.value.querySelectorAll("button:not([disabled]), input:not([disabled]), [href]")
  );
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

const fetchDF = async () => {
  loading.value = true;
  dfError.value = "";
  try {
    const res = await apiFetch("/api/system/df");
    if (unmounted) return;
    if (res.ok) {
      dfData.value = await res.json();
    } else {
      dfError.value = await getAPIError(res, `Could not read disk usage (HTTP ${res.status}).`);
    }
  } catch {
    if (!unmounted) dfError.value = "Could not reach the server to read disk usage.";
  } finally {
    if (!unmounted) loading.value = false;
  }
};

// startCleanup asks the server for the exact list a clean-up would delete.
// Nothing is deleted without that list: if it cannot be produced the person
// sees why instead of getting an unreviewed clean-up.
const startCleanup = async () => {
  if (previewing.value || pruning.value) return;
  previewing.value = true;
  previewNotice.value = "";
  const res = await api(`/api/system/prune/preview?${previewQuery(targets.value, pruneAllImages.value)}`);
  if (unmounted) return;
  previewing.value = false;
  if (!res.ok || !res.data || !res.data.token) {
    previewNotice.value = res.ok
      ? "The server did not return a clean-up preview. Nothing was deleted."
      : `Could not prepare the clean-up preview: ${res.error}`;
    return;
  }
  preview.value = res.data;
  acknowledged.value = false;
  step.value = "preview";
};

const backToSelection = () => {
  step.value = "select";
  preview.value = null;
  acknowledged.value = false;
};

// confirmCleanup deletes what was previewed. The token binds the request to
// that list: if anything changed in the meantime the server refuses.
const confirmCleanup = async () => {
  if (pruning.value || !canConfirm.value) return;
  pruning.value = true;
  previewNotice.value = "";
  const res = await api("/api/operations/system.prune/run", {
    method: "POST",
    body: { params: runParams(targets.value, pruneAllImages.value, preview.value.token) }
  });
  pruning.value = false;
  const outcome = runOutcome(res);
  if (outcome.ok) {
    showToast("Disk reclaim complete", `${outcome.message}.`, "success");
    emit("reclaimed", res.data);
    emit("close");
    return;
  }
  previewNotice.value = outcome.message;
  if (outcome.stale) {
    backToSelection();
    await fetchDF();
  }
};

onMounted(async () => {
  previousActiveElement = document.activeElement;
  fetchDF();
  await nextTick();
  dialogRef.value?.querySelector(".close-btn")?.focus();
});

onUnmounted(() => {
  unmounted = true;
  if (previousActiveElement && typeof previousActiveElement.focus === "function") {
    previousActiveElement.focus();
  }
});
</script>
<style scoped>
.prune-modal {
  width: 580px;
  max-width: 95vw;
}

.prune-title-wrapper {
  display: flex;
  gap: 0.75rem;
  align-items: center;
}

.prune-icon {
  width: 42px;
  height: 42px;
  border-radius: 10px;
  background: rgba(239, 68, 68, 0.15);
  color: #ef4444;
  display: flex;
  align-items: center;
  justify-content: center;
}

.prune-title-wrapper h3 {
  margin: 0;
  font-size: 1.15rem;
}

.prune-sub {
  font-size: 0.75rem;
  color: var(--text-mute);
}

.total-reclaim-banner {
  background: linear-gradient(135deg, rgba(16, 185, 129, 0.15), rgba(59, 130, 246, 0.15));
  border: 1px solid rgba(16, 185, 129, 0.3);
  border-radius: 10px;
  padding: 1.25rem;
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 1.25rem;
}

.banner-lbl {
  font-size: 0.8rem;
  color: var(--success);
  text-transform: uppercase;
  font-weight: 600;
  letter-spacing: 0.5px;
}

.banner-val {
  margin: 0.25rem 0 0 0;
  font-size: 1.8rem;
  font-weight: 700;
  color: #10b981;
}

.banner-layers {
  font-size: 0.8rem;
  color: var(--text-mute);
}

.targets-list {
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
  margin-bottom: 1rem;
}

.target-card {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0.85rem 1rem;
  border-radius: 8px;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  cursor: pointer;
  transition: all 0.15s ease;
}

.target-card:hover {
  background: var(--card-hover);
}

.target-card.selected {
  border-color: rgba(59, 130, 246, 0.5);
  background: rgba(59, 130, 246, 0.08);
}

.target-left {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.target-text {
  display: flex;
  flex-direction: column;
}

.target-text strong {
  font-size: 0.9rem;
}

.target-desc {
  font-size: 0.75rem;
  color: var(--text-mute);
}

.target-size {
  font-size: 0.9rem;
  font-weight: 600;
}

.target-size.reclaimable {
  color: #10b981;
}

.all-images-toggle {
  background: var(--bg-subtle);
  padding: 0.6rem 0.8rem;
  border-radius: 6px;
}

.loading-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 0.75rem;
  padding: 2.5rem 1rem;
  color: var(--text-mute);
  font-size: 0.85rem;
}

.df-error {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 0.75rem;
  padding: 1.5rem 1rem;
  text-align: center;
  color: var(--error);
  overflow-wrap: anywhere;
}

.all-images-label {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.8rem;
  color: var(--text-mute);
  cursor: pointer;
}

.all-images-label.disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.modal-header {
  display: flex;
  align-items: flex-start;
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

.close-btn:hover:not(:disabled) {
  background: var(--bg-subtle);
  color: var(--text-main);
}

.close-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}

.modal-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
  transform: none;
}

@media (max-width: 560px) {
  .total-reclaim-banner {
    flex-direction: column;
    align-items: flex-start;
    gap: 0.5rem;
  }
  .target-card {
    gap: 0.5rem;
  }
}
</style>
