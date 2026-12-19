<template>
  <div class="page-container">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Docker Images <span class="badge badge-dim" style="font-size: 0.8rem; margin-left: 0.5rem; vertical-align: middle;">{{ images.length }} Total</span></h1>
        <p class="subtitle">{{ isHubMode ? 'Manage images across every connected node' : 'Manage local images and clear disk space' }}</p>
      </div>
      <div class="header-actions" style="display: flex; gap: 1rem; align-items: center;">
        <label v-if="isHubMode" class="node-filter">
          <span>Node</span>
          <select v-model="nodeFilter">
            <option value="all">All nodes</option>
            <option v-for="node in nodeOptions" :key="node" :value="node">{{ node }}</option>
          </select>
        </label>
        <div class="search-box glass" style="margin: 0; min-width: 250px;">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.5">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input
            type="text"
            v-model="searchQuery"
            aria-label="Search images by ID or tag"
            placeholder="Search by ID or Tag..."
          />
        </div>
        <button class="btn btn-warning" @click="pruneImages" :disabled="isLoading || confirmModal.show">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="18" height="18">
            <polyline points="3 6 5 6 21 6"></polyline>
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
          </svg>
          Prune Unused
        </button>
      </div>
    </div>

    <div class="content-wrapper">
      <div v-if="isLoading && images.length === 0" class="loading-state" role="status" aria-label="Loading images">
        <div class="spinner"></div>
      </div>
      
      <div class="premium-table-container" v-else>
        <table class="premium-table">
          <thead>
            <tr>
              <th>ID</th>
              <th v-if="isHubMode">Node</th>
              <th>Used By</th>
              <th>Tags</th>
              <th>Size</th>
              <th>Created</th>
              <th class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody v-if="filteredImages.length > 0">
            <tr v-for="img in filteredImages" :key="`${img.node_id || 'local'}:${img.Id}`">
              <td data-label="ID"><strong>{{ img.Id.replace('sha256:', '').substring(0, 12) }}</strong></td>
              <td v-if="isHubMode" data-label="Node"><span class="badge badge-dim mini">{{ resourceNode(img) }}</span></td>
              <td data-label="Used By">
                <span v-if="getContainersUsingImage(img).length > 0" class="text-mute"><small>{{ getContainersUsingImage(img).join(', ') }}</small></span>
                <span v-else class="text-mute"><small>—</small></span>
              </td>
              <td data-label="Tags">
                <span v-if="img.RepoTags && img.RepoTags.length > 0">
                  <span v-for="tag in img.RepoTags" :key="tag" class="badge badge-dim mini" style="margin-right: 4px;">{{ tag }}</span>
                </span>
                <span v-else class="text-mute">—</span>
              </td>
              <td data-label="Size">{{ formatBytes(img.Size) }}</td>
              <td data-label="Created">{{ formatDate(img.Created) }}</td>
              <td data-label="Actions" class="text-right">
                <button class="action-btn danger" @click="requestRemoveImage(img)" data-tooltip="Remove" :aria-label="`Remove image ${img.Id.replace('sha256:', '').substring(0, 12)}`">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="16" height="16">
                    <polyline points="3 6 5 6 21 6"></polyline>
                    <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                  </svg>
                </button>
              </td>
            </tr>
          </tbody>
          <tbody v-else>
            <tr>
              <td :colspan="isHubMode ? 7 : 6" class="empty-state">{{ loadError || 'No images found.' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Confirmation Modal -->
    <div v-if="confirmModal.show" class="modal-overlay" @click.self="!confirmModal.isProcessing && closeConfirm()">
      <div ref="confirmRef" class="modal-content shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="images-confirm-title">
        <div :class="['modal-icon', confirmModal.type]">
          <svg v-if="confirmModal.type === 'error'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24">
            <polyline points="3 6 5 6 21 6"></polyline>
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
          </svg>
          <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="24" height="24">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
            <line x1="12" y1="9" x2="12" y2="13"></line>
            <line x1="12" y1="17" x2="12.01" y2="17"></line>
          </svg>
        </div>
        <div class="modal-text-center">
          <h3 id="images-confirm-title">{{ confirmModal.title }}</h3>
          <p>{{ confirmModal.message }}</p>
          <div v-if="confirmModal.showRemoveContainers" class="modal-checkbox-wrapper" style="margin-top: 1rem; text-align: left;">
            <label class="checkbox-label" style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
              <input type="checkbox" v-model="confirmModal.removeContainers" />
              Remove stopped containers first
            </label>
            <p class="text-mute" style="font-size: 0.8rem; margin-top: 0.2rem; margin-left: 1.5rem; margin-bottom: 0.5rem;">Prunes stopped containers to release held images before pruning.</p>
          </div>
          <div v-if="confirmModal.showAllUnused" class="modal-checkbox-wrapper" style="text-align: left;">
            <label class="checkbox-label" style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
              <input type="checkbox" v-model="confirmModal.allUnused" />
              Prune All Unused Images (not just dangling)
            </label>
            <p class="text-mute" style="font-size: 0.8rem; margin-top: 0.2rem; margin-left: 1.5rem;">Removes any image that is not referenced by any container.</p>
          </div>
        </div>
        <div class="modal-actions">
          <button class="modal-btn cancel" :disabled="confirmModal.isProcessing" @click="closeConfirm">Cancel</button>
          <button :class="['modal-btn confirm', confirmModal.type]" :disabled="confirmModal.isProcessing" @click="executeConfirm">
            <span v-if="confirmModal.isProcessing">Processing...</span>
            <span v-else>Confirm</span>
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
// Docker image management page: list/search images, remove one, or prune all
// unused ones (with an optional "remove stopped containers first" step).
import { ref, computed, onMounted, onUnmounted, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { apiFetch, getAPIError } from '../utils/apiFetch';
import { formatBytes, sharedState, showToast } from '../utils/sharedState';
import { pruneReclaimedBytes } from '../utils/pruneHelpers';
import { useContainers } from '../composables/useContainers';
import { useModalA11y } from '../composables/useModalA11y';

const images = ref([]);
const isLoading = ref(true);
const loadError = ref('');
const confirmRef = ref(null);
let disposed = false;
let fetchSeq = 0;
const searchQuery = ref('');
const route = useRoute();
const router = useRouter();
const nodeFilter = ref(typeof route.query.node === 'string' ? route.query.node : 'all');
const { containers } = useContainers();
const isHubMode = computed(() => sharedState.deploymentMode === 'hub');
const resourceNode = (resource) => resource.node_id || sharedState.localNodeId || 'local';
const nodeOptions = computed(() => [...new Set([
  sharedState.localNodeId,
  ...images.value.map(resourceNode),
  ...(nodeFilter.value !== 'all' ? [nodeFilter.value] : [])
].filter(Boolean))].sort());

const getContainersUsingImage = (image) => {
  if (!containers.value) return [];
  const using = [];
  for (const c of containers.value) {
    const sameNode = !isHubMode.value || resourceNode(c) === resourceNode(image);
    if (sameNode && (c.image_id === image.Id || c.image === image.Id || (image.RepoTags || []).includes(c.image))) {
      using.push(c.name ? c.name.replace(/^\//, '') : c.id.substring(0, 12));
    }
  }
  return using;
};

const filteredImages = computed(() => {
  const query = searchQuery.value.toLowerCase().trim();
  return images.value.filter(img => {
    const id = img.Id.toLowerCase();
    const tags = (img.RepoTags || []).join(' ').toLowerCase();
    const matchesNode = nodeFilter.value === 'all' || resourceNode(img) === nodeFilter.value;
    return matchesNode && (!query || id.includes(query) || tags.includes(query));
  });
});

const nodeURL = (path, nodeID) => {
  if (!isHubMode.value || !nodeID) return path;
  return `${path}${path.includes('?') ? '&' : '?'}node_id=${encodeURIComponent(nodeID)}`;
};

watch(nodeFilter, (node) => {
  const query = { ...route.query };
  if (node === 'all') delete query.node;
  else query.node = node;
  router.replace({ query });
});

watch(() => route.query.node, (node) => {
  const nextNode = typeof node === 'string' ? node : 'all';
  if (nodeFilter.value !== nextNode) nodeFilter.value = nextNode;
});

// fetchImages loads the full image list from the backend.
const fetchImages = async () => {
  const seq = ++fetchSeq;
  isLoading.value = true;
  try {
    const res = await apiFetch('/api/images');
    if (seq !== fetchSeq || disposed) return;
    if (res.ok) {
      const data = await res.json();
      if (seq !== fetchSeq || disposed) return;
      images.value = Array.isArray(data?.Items) ? data.Items : (Array.isArray(data) ? data : []);
      loadError.value = '';
    } else {
      loadError.value = await getAPIError(res, 'Failed to fetch images.');
      showToast('Error', loadError.value, 'error');
    }
  } catch (err) {
    if (seq !== fetchSeq || disposed) return;
    loadError.value = 'Failed to fetch images. The server could not be reached.';
    showToast('Error', 'Failed to fetch images', 'error');
  } finally {
    if (seq === fetchSeq) isLoading.value = false;
  }
};

// confirmModal drives a single reusable confirmation dialog for both the
// per-image remove and the bulk prune actions; `action` holds the callback to
// run if the user confirms.
const confirmModal = ref({
  show: false,
  title: '',
  message: '',
  type: 'warning',
  action: null,
  showRemoveContainers: false,
  removeContainers: false,
  showAllUnused: false,
  allUnused: false,
  isProcessing: false
});

// openConfirm configures and shows the confirmation modal for a destructive action.
const openConfirm = (title, message, type, action, showRemoveContainers = false, showAllUnused = false) => {
  confirmModal.value = { 
    show: true, 
    title, 
    message, 
    type, 
    action,
    showRemoveContainers,
    removeContainers: false,
    showAllUnused,
    allUnused: false,
    isProcessing: false
  };
};

// closeConfirm hides the modal without running its action.
const closeConfirm = () => {
  confirmModal.value.show = false;
  confirmModal.value.action = null;
  confirmModal.value.isProcessing = false;
};

// executeConfirm runs the modal's pending action (passing along any
// checkbox options the user set) then closes it.
const executeConfirm = async () => {
  if (confirmModal.value.isProcessing) return;
  if (confirmModal.value.action) {
    confirmModal.value.isProcessing = true;
    try {
      await confirmModal.value.action({
        removeContainers: confirmModal.value.removeContainers,
        allUnused: confirmModal.value.allUnused
      });
    } finally {
      confirmModal.value.isProcessing = false;
    }
  }
  closeConfirm();
};

// requestRemoveImage opens the confirmation modal for deleting one image by ID.
const requestRemoveImage = (image) => {
  const nodeID = resourceNode(image);
  openConfirm('Remove Image', `Remove image ${image.Id.substring(0, 12)} from ${nodeID}?`, 'error', async () => {
    try {
      const res = await apiFetch(nodeURL(`/api/images/${encodeURIComponent(image.Id)}`, nodeID), { method: 'DELETE' });
      if (res.ok) {
        showToast('Success', 'Image removed', 'success');
        fetchImages();
      } else {
        showToast('Error', await getAPIError(res, 'Failed to remove'), 'error');
      }
    } catch (err) {
      showToast('Error', 'Connection error', 'error');
    }
  });
};

// pruneImages opens the confirmation modal for removing all unused images.
const pruneImages = () => {
  const targets = isHubMode.value
    ? (nodeFilter.value === 'all' ? nodeOptions.value : [nodeFilter.value])
    : [null];
  const targetLabel = isHubMode.value
    ? (nodeFilter.value === 'all' ? `all ${targets.length} nodes` : nodeFilter.value)
    : 'this node';
  openConfirm('Prune Unused Images', `Prune unused images on ${targetLabel}? This action cannot be undone.`, 'warning', async (options) => {
    try {
      let reclaimed = 0;
      const warnings = [];
      const failures = [];
      for (const nodeID of targets) {
        const res = await apiFetch(nodeURL('/api/images/prune', nodeID), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            remove_containers: options.removeContainers,
            all_unused: options.allUnused
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          failures.push(`${nodeID || 'local'}: ${data.error || 'prune failed'}`);
          continue;
        }
        reclaimed += pruneReclaimedBytes(data);
        if (data.Warning) warnings.push(`${nodeID || 'local'}: ${data.Warning}`);
      }
      if (failures.length > 0) {
        showToast('Prune incomplete', failures.join(' · '), 'error');
      } else {
        const summary = `Pruned images on ${targets.length} node${targets.length === 1 ? '' : 's'}. Freed ${formatBytes(reclaimed)}`;
        if (warnings.length > 0) showToast('Pruned with warnings', `${summary}. ${warnings.join(' · ')}`, 'warning');
        else showToast('Success', summary, 'success');
      }
      fetchImages();
    } catch (err) {
      showToast('Error', 'Connection error', 'error');
    }
  }, true, true);
};

// formatDate renders a Unix timestamp as a locale date/time string.
const formatDate = (ts) => {
  if (!ts) return 'Unknown';
  return new Date(ts * 1000).toLocaleString();
};

onMounted(() => {
  fetchImages();
});

useModalA11y(() => confirmModal.value.show, confirmRef, () => {
  if (!confirmModal.value.isProcessing) closeConfirm();
});

onUnmounted(() => {
  disposed = true;
});
</script>

<style scoped>
.tags-container {
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem;
}

.node-filter {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  color: var(--text-mute);
  font-size: 0.68rem;
  font-weight: 800;
  text-transform: uppercase;
}

.node-filter select {
  min-height: 38px;
  padding: 0 2rem 0 0.7rem;
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  background: var(--bg-input);
  color: var(--text-main);
  font: inherit;
  text-transform: none;
}
</style>
