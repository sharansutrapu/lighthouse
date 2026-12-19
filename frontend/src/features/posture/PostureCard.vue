<template>
  <section class="pst-panel pst-card" aria-labelledby="pst-card-title">
    <div class="pst-card-head">
      <h3 id="pst-card-title">Security posture</h3>
      <span v-if="ready && findings.length" class="pst-chips" aria-label="Open findings by severity">
        <span v-for="s in chipSeverities" :key="s" class="badge" :class="[severityBadge(s), `pst-sev-${s}`]">{{ counts[s] }} {{ s }}</span>
      </span>
      <router-link v-if="!remote" class="pst-btn-link" :to="{ path: '/posture', query: { subject: name } }">View in Posture</router-link>
    </div>

    <p v-if="remote" class="pst-muted pst-small" style="margin: 0">
      Posture checks cover the Docker host LightHouse runs on. Containers on remote nodes are not evaluated.
    </p>

    <div v-else-if="loading" class="pst-muted" role="status" aria-live="polite">
      <span class="pst-spinner" aria-hidden="true"></span>Checking this container&hellip;
    </div>

    <div v-else-if="error" class="pst-notice pst-notice-error" role="alert">
      <span>Could not load the findings: {{ error }}</span>
      <button type="button" class="pst-btn-link" @click="load">Try again</button>
    </div>

    <p v-else-if="!findings.length" class="pst-dim" style="margin: 0">No open findings for this container.</p>

    <template v-else>
      <ul class="pst-card-list">
        <li v-for="f in shown" :key="f.id" class="pst-card-item">
          <div class="pst-card-item-main">
            <span class="pst-cell-title">
              <span class="badge" :class="[severityBadge(f.severity), `pst-sev-${f.severity}`]">{{ severityLabel(f.severity) }}</span>
              {{ f.title }}
              <code>{{ f.rule_id }}</code>
            </span>
            <span class="pst-detail">{{ f.detail }}</span>
            <span class="pst-muted pst-small">{{ f.remediation }}</span>
          </div>
          <div class="pst-actions">
            <button
              v-if="kindOf(f) === 'op'"
              type="button"
              class="btn pst-btn-primary pst-btn-sm"
              :title="f.fix.description || f.fix.label"
              @click="fixing = f"
            >
              {{ f.fix.label }}
            </button>
            <component
              :is="isInternal(f.fix.url) ? 'router-link' : 'a'"
              v-else-if="kindOf(f) === 'link'"
              class="btn pst-btn-secondary pst-btn-sm"
              v-bind="linkAttrs(f.fix.url)"
            >
              {{ f.fix.label }}
            </component>
          </div>
        </li>
      </ul>
      <p v-if="findings.length > shown.length" class="pst-muted pst-small" style="margin: 0.6rem 0 0">
        and {{ findings.length - shown.length }} more.
        <router-link class="pst-btn-link" :to="{ path: '/posture', query: { subject: name } }">See all</router-link>
      </p>
    </template>

    <FixDialog v-if="fixing" :finding="fixing" @close="fixing = null" @done="onFixed" />
  </section>
</template>

<script setup>
// The "Security posture" section of a container's page: its open findings with
// severity chips and the one-click fix where there is one. The posture API
// filters by what the signed-in account may see, so a container the account
// cannot see simply has no findings here.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { api } from '../_shared/api.js';
import { showToast } from '../../utils/sharedState';
import { countsBySeverity, fixKind, isInternalLink, safeFixLink, severityBadge, severityLabel, sortFindings } from './postureHelpers.js';
import FixDialog from './FixDialog.vue';
import './posture.css';

const SHOWN = 5;

const props = defineProps({
  // The container of the page: { name, id, is_remote, ... }.
  container: { type: Object, required: true },
});

const findings = ref([]);
const loading = ref(true);
const ready = ref(false);
const error = ref('');
const fixing = ref(null);

const name = computed(() => String(props.container?.name || '').replace(/^\//, ''));
const remote = computed(() => !!props.container?.is_remote);
const sorted = computed(() => sortFindings(findings.value));
const shown = computed(() => sorted.value.slice(0, SHOWN));
const counts = computed(() => countsBySeverity(findings.value));
const chipSeverities = computed(() => ['critical', 'high', 'medium', 'low', 'info'].filter((s) => counts.value[s] > 0));

const kindOf = (f) => fixKind(f.fix);
const isInternal = (url) => isInternalLink(url);
const linkAttrs = (url) => {
  const safe = safeFixLink(url);
  return isInternalLink(safe) ? { to: safe } : { href: safe, target: '_blank', rel: 'noopener noreferrer' };
};

let timer = null;
let alive = true;
let loadSeq = 0;

const load = async () => {
  if (remote.value || !name.value) {
    loading.value = false;
    return;
  }
  const seq = ++loadSeq;
  loading.value = !ready.value;
  const res = await api(`/api/posture/findings?category=container&status=open&limit=50&subject=${encodeURIComponent(name.value)}`);
  if (!alive || seq !== loadSeq) return;
  if (res.ok) {
    findings.value = res.data.findings || [];
    error.value = '';
    ready.value = true;
  } else {
    error.value = res.error;
  }
  loading.value = false;
};

// The daemon reports the update and the worker re-evaluates the container a few
// seconds later, so look again then.
const onFixed = async ({ message }) => {
  fixing.value = null;
  showToast('Fix applied', message, 'success');
  await load();
  timer = setTimeout(load, 5000);
};

watch([name, () => props.container?.id], () => {
  ready.value = false;
  findings.value = [];
  load();
});

onMounted(load);
onBeforeUnmount(() => {
  alive = false;
  clearTimeout(timer);
});
</script>
