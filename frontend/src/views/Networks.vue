<template>
  <div class="page-container">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Docker Networks <span class="badge badge-dim" style="font-size: 0.8rem; margin-left: 0.5rem; vertical-align: middle;">{{ networks.length }} Total</span></h1>
        <p class="subtitle">{{ isHubMode ? 'Manage network topology across every connected node' : 'Manage network topologies and isolation' }}</p>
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
            aria-label="Search networks"
            placeholder="Search networks..."
          />
        </div>
        <button class="btn btn-warning" @click="pruneNetworks" :disabled="isLoading || confirmModal.show">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" width="18" height="18">
            <polyline points="3 6 5 6 21 6"></polyline>
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
          </svg>
          Prune Unused
        </button>
      </div>
    </div>

    <div class="content-wrapper">
      <div v-if="isLoading && networks.length === 0" class="loading-state" role="status" aria-label="Loading networks">
        <div class="spinner"></div>
      </div>
      
      <div class="premium-table-container" v-else>
        <table class="premium-table">
          <thead>
            <tr>
              <th>Name</th>
              <th v-if="isHubMode">Node</th>
              <th>Used By</th>
              <th>Driver</th>
              <th>Scope</th>
              <th>Subnet</th>
              <th class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody v-if="filteredNetworks.length > 0">
            <tr v-for="net in filteredNetworks" :key="`${net.node_id || 'local'}:${net.Id}`">
              <td data-label="Name"><strong>{{ net.Name }}</strong></td>
              <td v-if="isHubMode" data-label="Node"><span class="badge badge-dim mini">{{ resourceNode(net) }}</span></td>
              <td data-label="Used By">
                <span v-if="getContainersUsingNetwork(net).length > 0" class="text-mute"><small>{{ getContainersUsingNetwork(net).join(', ') }}</small></span>
                <span v-else class="text-mute"><small>—</small></span>
              </td>
              <td data-label="Driver"><span class="badge badge-dim mini">{{ net.Driver }}</span></td>
              <td data-label="Scope">{{ net.Scope }}</td>
              <td data-label="Subnet">
                <span v-if="net.IPAM && net.IPAM.Config && net.IPAM.Config.length > 0" class="text-mute">
                  {{ net.IPAM.Config[0].Subnet }}
                </span>
                <span v-else class="text-mute">—</span>
              </td>
              <td data-label="Actions" class="text-right">
                <button
                  class="action-btn danger"
                  :disabled="isBuiltinNetwork(net)"
                  :title="isBuiltinNetwork(net) ? 'Built-in Docker networks cannot be removed' : undefined"
                  :aria-label="`Remove network ${net.Name}`"
                  @click="requestRemoveNetwork(net)"
                  data-tooltip="Remove"
                >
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
              <td :colspan="isHubMode ? 7 : 6" class="empty-state">{{ loadError || 'No networks found.' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Confirmation Modal -->
    <div v-if="confirmModal.show" class="modal-overlay" @click.self="!confirmModal.isProcessing && closeConfirm()">
      <div ref="confirmRef" class="modal-content shadow-2xl" role="dialog" aria-modal="true" aria-labelledby="networks-confirm-title">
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
          <h3 id="networks-confirm-title">{{ confirmModal.title }}</h3>
          <p>{{ confirmModal.message }}</p>
          <div v-if="confirmModal.showRemoveContainers" class="modal-checkbox-wrapper" style="margin-top: 1rem; text-align: left;">
            <label class="checkbox-label" style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
              <input type="checkbox" v-model="confirmModal.removeContainers" />
              Remove stopped containers first
            </label>
            <p class="text-mute" style="font-size: 0.8rem; margin-top: 0.2rem; margin-left: 1.5rem;">Prunes stopped containers to release held networks before pruning.</p>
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
// Docker network management page: list/search networks, remove one, or prune
// all unused ones. Mirrors Images.vue/Volumes.vue's confirm-modal pattern.
import { ref, computed, onMounted, onUnmounted, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { apiFetch, getAPIError } from '../utils/apiFetch';
import { sharedState, showToast } from '../utils/sharedState';
import { useContainers } from '../composables/useContainers';
import { useModalA11y } from '../composables/useModalA11y';

const networks = ref([]);
const isLoading = ref(true);
const loadError = ref('');
const confirmRef = ref(null);
let disposed = false;
let fetchSeq = 0;
const isBuiltinNetwork = (net) => ['bridge', 'host', 'none'].includes(net.Name);
const searchQuery = ref('');
const route = useRoute();
const router = useRouter();
const nodeFilter = ref(typeof route.query.node === 'string' ? route.query.node : 'all');
const { containers } = useContainers();
const isHubMode = computed(() => sharedState.deploymentMode === 'hub');
const resourceNode = (resource) => resource.node_id || sharedState.localNodeId || 'local';
const nodeOptions = computed(() => [...new Set([
  sharedState.localNodeId,
  ...networks.value.map(resourceNode),
  ...(nodeFilter.value !== 'all' ? [nodeFilter.value] : [])
].filter(Boolean))].sort());

const getContainersUsingNetwork = (network) => {
  if (!containers.value) return [];
  const using = [];
  for (const c of containers.value) {
    if (isHubMode.value && resourceNode(c) !== resourceNode(network)) continue;
    if (c.networks && c.networks.Networks && c.networks.Networks[network.Name]) {
      using.push(c.name ? c.name.replace(/^\//, '') : c.id.substring(0, 12));
    }
  }
  return using;
};

const filteredNetworks = computed(() => {
  const query = searchQuery.value.toLowerCase().trim();
  return networks.value.filter(net => {
    const name = (net.Name || '').toLowerCase();
    const driver = (net.Driver || '').toLowerCase();
    const matchesNode = nodeFilter.value === 'all' || resourceNode(net) === nodeFilter.value;
    return matchesNode && (!query || name.includes(query) || driver.includes(query));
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

// fetchNetworks loads the full network list from the backend.
const fetchNetworks = async () => {
  const seq = ++fetchSeq;
  isLoading.value = true;
  try {
    const res = await apiFetch('/api/networks');
    if (seq !== fetchSeq || disposed) return;
    if (res.ok) {
      const data = await res.json();
      if (seq !== fetchSeq || disposed) return;
      networks.value = Array.isArray(data?.Items) ? data.Items : (Array.isArray(data) ? data : []);
      loadError.value = '';
    } else {
      loadError.value = await getAPIError(res, 'Failed to fetch networks.');
      showToast('Error', loadError.value, 'error');
    }
  } catch (err) {
    if (seq !== fetchSeq || disposed) return;
    loadError.value = 'Failed to fetch networks. The server could not be reached.';
    showToast('Error', 'Failed to fetch networks', 'error');
  } finally {
    if (seq === fetchSeq) isLoading.value = false;
  }
};

// confirmModal drives the single reusable confirmation dialog for both the
// per-network remove and the bulk prune actions.
const confirmModal = ref({
  show: false,
  title: '',
  message: '',
  type: 'warning',
  action: null,
  showRemoveContainers: false,
  removeContainers: false,
  isProcessing: false
});

// openConfirm configures and shows the confirmation modal for a destructive action.
const openConfirm = (title, message, type, action, showRemoveContainers = false) => {
  confirmModal.value = { 
    show: true, 
    title, 
    message, 
    type, 
    action,
    showRemoveContainers,
    removeContainers: false,
    isProcessing: false
  };
};

// closeConfirm hides the modal without running its action.
const closeConfirm = () => {
  confirmModal.value.show = false;
  confirmModal.value.action = null;
  confirmModal.value.isProcessing = false;
};

// executeConfirm runs the modal's pending action then closes it.
const executeConfirm = async () => {
  if (confirmModal.value.isProcessing) return;
  if (confirmModal.value.action) {
    confirmModal.value.isProcessing = true;
    try {
      await confirmModal.value.action({
        removeContainers: confirmModal.value.removeContainers
      });
    } finally {
      confirmModal.value.isProcessing = false;
    }
  }
  closeConfirm();
};

// requestRemoveNetwork opens the confirmation modal for deleting one network by ID.
const requestRemoveNetwork = (network) => {
  const nodeID = resourceNode(network);
  openConfirm('Remove Network', `Remove ${network.Name} from ${nodeID}?`, 'error', async () => {
    try {
      const res = await apiFetch(nodeURL(`/api/networks/${encodeURIComponent(network.Id)}`, nodeID), { method: 'DELETE' });
      if (res.ok) {
        showToast('Success', 'Network removed', 'success');
        fetchNetworks();
      } else {
        showToast('Error', await getAPIError(res, 'Failed to remove'), 'error');
      }
    } catch (err) {
      showToast('Error', 'Connection error', 'error');
    }
  });
};

// pruneNetworks opens the confirmation modal for removing all unused networks.
const pruneNetworks = () => {
  const targets = isHubMode.value
    ? (nodeFilter.value === 'all' ? nodeOptions.value : [nodeFilter.value])
    : [null];
  const targetLabel = isHubMode.value
    ? (nodeFilter.value === 'all' ? `all ${targets.length} nodes` : nodeFilter.value)
    : 'this node';
  openConfirm('Prune Unused Networks', `Prune unused networks on ${targetLabel}? This action cannot be undone.`, 'warning', async (options) => {
    try {
      const warnings = [];
      const failures = [];
      for (const nodeID of targets) {
        const res = await apiFetch(nodeURL('/api/networks/prune', nodeID), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ remove_containers: options.removeContainers })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          failures.push(`${nodeID || 'local'}: ${data.error || 'prune failed'}`);
          continue;
        }
        if (data.Warning) warnings.push(`${nodeID || 'local'}: ${data.Warning}`);
      }
      if (failures.length > 0) {
        showToast('Prune incomplete', failures.join(' · '), 'error');
      } else {
        const summary = `Pruned networks on ${targets.length} node${targets.length === 1 ? '' : 's'}`;
        if (warnings.length > 0) showToast('Pruned with warnings', `${summary}. ${warnings.join(' · ')}`, 'warning');
        else showToast('Success', summary, 'success');
      }
      fetchNetworks();
    } catch (err) {
      showToast('Error', 'Connection error', 'error');
    }
  }, true);
};

onMounted(() => {
  fetchNetworks();
});

useModalA11y(() => confirmModal.value.show, confirmRef, () => {
  if (!confirmModal.value.isProcessing) closeConfirm();
});

onUnmounted(() => {
  disposed = true;
});
</script>

<style scoped>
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
