<template>
  <div class="page-container animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>SBOM Inventory</h1>
        <p class="subtitle">
          Find running containers that ship a package, or inspect and download CycloneDX SBOMs for scanned images.
        </p>
      </div>
      <div class="sbom-tabs" role="tablist" aria-label="SBOM views">
        <button
          type="button"
          role="tab"
          :aria-selected="activeTab === 'search'"
          class="page-btn sm"
          :class="activeTab === 'search' ? 'primary' : 'glass'"
          @click="activeTab = 'search'"
        >
          Search by Package
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="activeTab === 'image'"
          class="page-btn sm"
          :class="activeTab === 'image' ? 'primary' : 'glass'"
          @click="activeTab = 'image'"
        >
          Inspect Image SBOM
        </button>
      </div>
    </div>

    <div v-show="activeTab === 'search'" class="content-wrapper">
      <form class="sbom-form" @submit.prevent="search">
        <div class="form-group">
          <label for="sbom-package">Package</label>
          <input id="sbom-package" v-model="form.pkg" class="form-input" placeholder="openssl" autocomplete="off" />
          <small v-if="errors.package" class="sbom-error">{{ errors.package }}</small>
        </div>
        <div class="form-group">
          <label for="sbom-version">Version (optional, end with * to match any suffix)</label>
          <input id="sbom-version" v-model="form.version" class="form-input" placeholder="3.0.*" autocomplete="off" />
          <small v-if="errors.version" class="sbom-error">{{ errors.version }}</small>
        </div>
        <label class="sbom-check"><input v-model="form.exact" type="checkbox" /> Exact package name</label>
        <button class="btn btn-primary" type="submit" :disabled="loading">{{ loading ? 'Searching…' : 'Search' }}</button>
      </form>

      <div v-if="error" class="empty-state-card glass-panel text-center">
        <h3>Search failed</h3>
        <p>{{ error }}</p>
      </div>

      <template v-else-if="result">
        <p class="subtitle" :class="{ 'sbom-warn': coverage.tone === 'warn' }">{{ coverage.text }}</p>
        <ul v-if="coverage.warnings.length" class="sbom-warnings">
          <li v-for="w in coverage.warnings" :key="w">{{ w }}</li>
        </ul>

        <div v-if="!result.results.length" class="empty-state-card glass-panel text-center">
          <h3>No matches</h3>
          <p>None of the searched containers ship {{ result.package }}.</p>
        </div>
        <div v-else class="sbom-list">
          <div v-for="r in result.results" :key="resultKey(r)" class="glass-panel sbom-row">
            <div class="sbom-row-head">
              <strong>{{ r.container }}</strong>
              <span v-if="r.node_id" class="badge badge-dim">{{ r.node_id }}</span>
              <span class="badge badge-dim" :title="matchHint(r.match)">{{ matchLabel(r.match) }}</span>
              <button type="button" class="page-btn glass sm sbom-inspect-btn" @click="inspectFromResult(r.image)">
                Inspect SBOM
              </button>
            </div>
            <code>{{ r.image }}</code>
            <div class="sbom-pkgs">
              <code v-for="p in formatPackages(r.packages)" :key="p">{{ p }}</code>
            </div>
          </div>
        </div>
        <p v-if="result.truncated" class="subtitle">Only the first results are shown; narrow the search to see the rest.</p>
      </template>
    </div>

    <div v-show="activeTab === 'image'" class="content-wrapper">
      <form class="sbom-form" @submit.prevent="loadImageSbom">
        <div class="form-group">
          <label for="sbom-image">Image reference</label>
          <input
            id="sbom-image"
            v-model="imageForm.image"
            class="form-input mono"
            placeholder="nginx:1.27"
            autocomplete="off"
            spellcheck="false"
          />
          <small v-if="imageErrorInput" class="sbom-error">{{ imageErrorInput }}</small>
        </div>
        <div class="sbom-img-actions">
          <button class="btn btn-primary" type="submit" :disabled="imageLoading">
            {{ imageLoading ? 'Loading…' : 'Inspect SBOM' }}
          </button>
          <button
            class="page-btn glass"
            type="button"
            :disabled="downloading"
            @click="downloadCycloneDx"
          >
            {{ downloading ? 'Downloading…' : 'Download CycloneDX' }}
          </button>
        </div>
      </form>

      <div v-if="imageError" class="empty-state-card glass-panel text-center">
        <h3>SBOM unavailable</h3>
        <p>{{ imageError }}</p>
      </div>

      <template v-else-if="imageSbom">
        <div class="glass-panel sbom-summary-card">
          <div class="sbom-summary-grid">
            <div>
              <span class="sbom-label">Image</span>
              <div class="mono sbom-val">{{ imageSbom.image }}</div>
            </div>
            <div>
              <span class="sbom-label">Digest</span>
              <div class="mono sbom-val" :title="imageSbom.image_digest">{{ formatDigest(imageSbom.image_digest) || '—' }}</div>
            </div>
            <div>
              <span class="sbom-label">Generated</span>
              <div class="sbom-val" :title="imageSbom.generated_at ? new Date(imageSbom.generated_at).toLocaleString() : ''">
                {{ imageSbom.generated_at ? timeAgo(imageSbom.generated_at) : '—' }}
              </div>
            </div>
            <div>
              <span class="sbom-label">Packages</span>
              <div class="sbom-val">{{ imageSbom.package_count }}</div>
            </div>
          </div>
          <p v-if="imageSbom.truncated || imageSbom.packages_truncated" class="sbom-warn sbom-trunc-note">
            Only the first {{ (imageSbom.packages || []).length }} packages are listed here. Download the CycloneDX file for the stored inventory.
          </p>
        </div>

        <div class="sbom-pkg-toolbar">
          <input
            v-model="pkgQuery"
            type="text"
            class="form-input sbom-pkg-filter"
            placeholder="Filter packages by name, version or PURL…"
            aria-label="Filter image packages"
          />
          <select v-model="pkgType" class="form-input sbom-pkg-type" aria-label="Filter by package type">
            <option value="all">All types</option>
            <option v-for="t in pkgTypes" :key="t" :value="t">{{ t }}</option>
          </select>
          <span class="subtitle sbom-pkg-count">
            {{ filteredImagePkgs.length }} of {{ (imageSbom.packages || []).length }} shown
          </span>
        </div>

        <div v-if="!filteredImagePkgs.length" class="empty-state-card glass-panel text-center">
          <h3>No matching packages</h3>
          <p>Try clearing the package filter.</p>
        </div>
        <div v-else class="glass-panel sbom-table-wrap">
          <table class="sbom-table" aria-label="Image SBOM packages">
            <thead>
              <tr>
                <th scope="col">Package</th>
                <th scope="col">Version</th>
                <th scope="col">Type</th>
                <th scope="col">PURL</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(p, idx) in filteredImagePkgs" :key="`${p.name}|${p.version}|${p.purl || idx}`">
                <td class="mono">{{ p.name }}</td>
                <td class="mono">{{ p.version || '—' }}</td>
                <td><span v-if="p.type" class="badge badge-dim">{{ p.type }}</span><span v-else>—</span></td>
                <td class="mono sbom-purl">{{ p.purl || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </div>
  </div>
</template>

<script setup>
import { computed, reactive, ref } from 'vue';
import { api } from '../_shared/api.js';
import { timeAgo } from '../_shared/format.js';
import { showToast } from '../../utils/sharedState';
import { downloadFromApi } from './download.js';
import { formatDigest } from './scanLogic.js';
import {
  coverageSummary,
  filterImagePackages,
  formatPackages,
  imageSbomUrl,
  matchHint,
  matchLabel,
  packageTypesOf,
  resultKey,
  sbomFilename,
  sbomQueryString,
  validateImageSbomQuery,
  validateSbomQuery,
} from './sbomLogic.js';

const activeTab = ref('search');

const form = reactive({ pkg: '', version: '', exact: false });
const errors = ref({});
const loading = ref(false);
const error = ref('');
const result = ref(null);
const coverage = computed(() => coverageSummary(result.value?.coverage));

let searchSeq = 0;
async function search() {
  if (loading.value) return;
  const check = validateSbomQuery(form);
  errors.value = check.errors;
  if (!check.ok) return;
  const seq = ++searchSeq;
  loading.value = true;
  error.value = '';
  const res = await api(`/api/sbom/search?${sbomQueryString(form)}`);
  if (seq !== searchSeq) return;
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    result.value = null;
    return;
  }
  result.value = { ...res.data, results: res.data?.results ?? [] };
}

const imageForm = reactive({ image: '' });
const imageErrorInput = ref('');
const imageLoading = ref(false);
const imageError = ref('');
const imageSbom = ref(null);
const downloading = ref(false);
const pkgQuery = ref('');
const pkgType = ref('all');

const pkgTypes = computed(() => packageTypesOf(imageSbom.value?.packages));
const filteredImagePkgs = computed(() =>
  filterImagePackages(imageSbom.value?.packages, { query: pkgQuery.value, type: pkgType.value }),
);

let imageSeq = 0;
async function loadImageSbom() {
  const check = validateImageSbomQuery(imageForm.image);
  imageErrorInput.value = check.error;
  if (!check.ok) return;
  const seq = ++imageSeq;
  imageLoading.value = true;
  imageError.value = '';
  pkgQuery.value = '';
  pkgType.value = 'all';
  const res = await api(imageSbomUrl(check.image));
  if (seq !== imageSeq) return;
  imageLoading.value = false;
  if (!res.ok) {
    imageError.value = res.error;
    imageSbom.value = null;
    return;
  }
  imageSbom.value = res.data;
}

async function downloadCycloneDx() {
  if (downloading.value) return;
  const check = validateImageSbomQuery(imageForm.image);
  imageErrorInput.value = check.error;
  if (!check.ok) return;
  downloading.value = true;
  try {
    await downloadFromApi(imageSbomUrl(check.image, 'cyclonedx'), sbomFilename(check.image));
    showToast('SBOM Downloaded', `Saved CycloneDX SBOM for ${check.image}.`, 'success');
  } catch (err) {
    showToast('Download Failed', err.message, 'error');
  } finally {
    downloading.value = false;
  }
}

function inspectFromResult(image) {
  imageForm.image = image;
  activeTab.value = 'image';
  loadImageSbom();
}
</script>

<style scoped>
.sbom-tabs { display: flex; gap: 0.5rem; flex-wrap: wrap; }
.sbom-form { display: grid; gap: 0.75rem; max-width: 36rem; margin-bottom: 1.25rem; }
.sbom-check { display: flex; gap: 0.5rem; align-items: center; }
.sbom-error { color: #ef4444; }
.sbom-warn { color: #f59e0b; }
.sbom-warnings { margin: 0 0 1rem 1.25rem; color: #f59e0b; }
.sbom-list { display: grid; gap: 0.75rem; }
.sbom-row { padding: 0.9rem 1rem; display: grid; gap: 0.4rem; }
.sbom-row-head { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; }
.sbom-inspect-btn { margin-left: auto; }
.sbom-pkgs { display: flex; gap: 0.4rem; flex-wrap: wrap; }
.sbom-img-actions { display: flex; gap: 0.65rem; flex-wrap: wrap; align-items: center; }

.sbom-summary-card { padding: 1rem 1.1rem; margin-bottom: 1rem; }
.sbom-summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 0.85rem; }
.sbom-label { display: block; font-size: 0.72rem; text-transform: uppercase; color: var(--text-mute); font-weight: 700; margin-bottom: 0.2rem; }
.sbom-val { font-size: 0.88rem; word-break: break-all; }
.sbom-trunc-note { margin: 0.75rem 0 0; font-size: 0.82rem; }

.sbom-pkg-toolbar { display: flex; flex-wrap: wrap; gap: 0.65rem; align-items: center; margin-bottom: 0.9rem; }
.sbom-pkg-filter { flex: 1; min-width: 200px; }
.sbom-pkg-type { width: auto; }
.sbom-pkg-count { margin: 0; font-size: 0.82rem; }

.sbom-table-wrap { padding: 0.75rem 1rem; overflow-x: auto; }
.sbom-table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
.sbom-table th { text-align: left; color: var(--text-mute); font-weight: 600; padding: 0.45rem; }
.sbom-table td { padding: 0.45rem; border-top: 1px solid var(--border); vertical-align: top; }
.sbom-purl { font-size: 0.76rem; color: var(--text-dim); word-break: break-all; }
</style>
