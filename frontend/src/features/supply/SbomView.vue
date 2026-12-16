<template>
  <div class="page-container animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>SBOM Search</h1>
        <p class="subtitle">
          Find the running containers that ship a package. The search reads the SBOMs created when images are scanned.
        </p>
      </div>
    </div>

    <div class="content-wrapper">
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
  </div>
</template>

<script setup>
import { computed, reactive, ref } from 'vue';
import { api } from '../_shared/api.js';
import {
  coverageSummary, formatPackages, matchHint, matchLabel, resultKey, sbomQueryString, validateSbomQuery,
} from './sbomLogic.js';

const form = reactive({ pkg: '', version: '', exact: false });
const errors = ref({});
const loading = ref(false);
const error = ref('');
const result = ref(null);
const coverage = computed(() => coverageSummary(result.value?.coverage));

async function search() {
  const check = validateSbomQuery(form);
  errors.value = check.errors;
  if (!check.ok) return;
  loading.value = true;
  error.value = '';
  const res = await api(`/api/sbom/search?${sbomQueryString(form)}`);
  loading.value = false;
  if (!res.ok) {
    error.value = res.error;
    result.value = null;
    return;
  }
  result.value = { ...res.data, results: res.data?.results ?? [] };
}
</script>

<style scoped>
.sbom-form { display: grid; gap: 0.75rem; max-width: 36rem; margin-bottom: 1.25rem; }
.sbom-check { display: flex; gap: 0.5rem; align-items: center; }
.sbom-error { color: #ef4444; }
.sbom-warn { color: #f59e0b; }
.sbom-warnings { margin: 0 0 1rem 1.25rem; color: #f59e0b; }
.sbom-list { display: grid; gap: 0.75rem; }
.sbom-row { padding: 0.9rem 1rem; display: grid; gap: 0.4rem; }
.sbom-row-head { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; }
.sbom-pkgs { display: flex; gap: 0.4rem; flex-wrap: wrap; }
</style>
