<template>
  <div class="pst-page animate-fade-in">
    <div class="page-header glass">
      <div class="header-left">
        <h1>Security posture</h1>
        <p class="subtitle">
          Benchmark-style checks of your containers, images and the Docker host, re-run every 15 minutes and whenever a container
          is created, started or updated. Every finding says how to fix it; many can be fixed in one click.
          <span v-if="evaluatedText" class="pst-muted">{{ evaluatedText }}</span>
        </p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn pst-btn-secondary" :disabled="loading || refreshing" @click="load()">
          {{ refreshing ? 'Refreshing…' : 'Refresh' }}
        </button>
        <button
          v-if="mayScan"
          type="button"
          class="btn pst-btn-primary"
          :disabled="scanning || (summary && summary.evaluating)"
          @click="scanNow"
        >
          {{ scanning || (summary && summary.evaluating) ? 'Scanning…' : 'Scan now' }}
        </button>
      </div>
    </div>

    <div v-if="loading && !summary" class="pst-panel pst-empty" role="status" aria-live="polite">
      <span class="pst-spinner" aria-hidden="true"></span> Loading posture&hellip;
    </div>

    <div v-else-if="loadError" class="pst-panel pst-empty" role="alert">
      <h3>Could not load the posture</h3>
      <p>{{ loadError }}</p>
      <button type="button" class="btn pst-btn-primary" @click="load()">Try again</button>
    </div>

    <template v-else-if="summary">
      <div v-if="summary.scope.remote_containers_not_evaluated > 0" class="pst-notice pst-notice-warn" role="note">
        <span>
          <strong>{{ plural(summary.scope.remote_containers_not_evaluated, 'container') }} on connected nodes
          {{ summary.scope.remote_containers_not_evaluated === 1 ? 'is' : 'are' }} not covered.</strong>
          The hub only holds an inventory of remote containers, not their configuration, so these checks cover the Docker host this
          LightHouse runs on.
        </span>
      </div>

      <div class="pst-grid">
        <section class="pst-panel" aria-labelledby="pst-score-title">
          <div class="pst-panel-head"><h2 id="pst-score-title">Score</h2></div>
          <div class="pst-score">
            <ScoreRing :score="summary.score" :grade="summary.grade || ''" />
            <div class="pst-score-side">
              <template v-if="summary.score !== null && summary.score !== undefined">
                <span class="pst-grade" :style="{ color: scoreColor(summary.score, summary.grade) }">{{ gradeLabel(summary.score, summary.grade) }}</span>
                <span v-if="deltaText" class="pst-delta" :class="`pst-delta-${deltaTone(summary.delta)}`">{{ deltaText }} since the previous snapshot</span>
                <TrendSparkline :trend="summary.trend" :score="summary.score" :grade="summary.grade || ''" />
              </template>
              <p v-else class="pst-muted pst-small" style="margin: 0">
                The host-wide score and the host findings are shown to administrators and accounts with system health access. Your
                own open findings are listed below.
              </p>
            </div>
          </div>
        </section>

        <section class="pst-panel" aria-labelledby="pst-counts-title">
          <div class="pst-panel-head"><h2 id="pst-counts-title">Open findings</h2></div>
          <div class="pst-counts" role="group" aria-label="Filter by severity">
            <button
              v-for="s in countSeverities"
              :key="s"
              type="button"
              class="pst-count"
              :class="`pst-count-${s}`"
              :aria-pressed="severity === s ? 'true' : 'false'"
              @click="toggleSeverity(s)"
            >
              <span class="pst-count-n">{{ summary.counts[s] || 0 }}</span>
              <span class="pst-count-label">{{ s }}</span>
            </button>
          </div>
          <p class="pst-muted pst-small" style="margin: 0.8rem 0 0">
            {{ plural(openTotal, 'open finding') }}<template v-if="summary.accepted">
              &middot; {{ summary.accepted }} accepted</template>.
            Click a severity to filter the table.
          </p>
        </section>

        <section class="pst-panel" aria-labelledby="pst-changes-title">
          <div class="pst-panel-head"><h2 id="pst-changes-title">What changed</h2></div>
          <p class="pst-dim pst-small" style="margin: 0">{{ changeSummary(summary.changes) }}</p>
          <template v-if="!summary.changes.baseline">
            <h3 v-if="summary.changes.new.length" class="pst-subhead">New</h3>
            <ul v-if="summary.changes.new.length" class="pst-list">
              <li v-for="c in summary.changes.new.slice(0, changeShown)" :key="`n${c.id}`">
                <span class="badge" :class="[severityBadge(c.severity), `pst-sev-${c.severity}`]">{{ c.severity }}</span>
                <span>{{ c.title }}</span>
                <span class="pst-muted">{{ c.subject }}</span>
              </li>
              <li v-if="summary.changes.new_total > Math.min(summary.changes.new.length, changeShown)" class="pst-muted">
                and {{ summary.changes.new_total - Math.min(summary.changes.new.length, changeShown) }} more
              </li>
            </ul>
            <h3 v-if="summary.changes.resolved.length" class="pst-subhead">Resolved</h3>
            <ul v-if="summary.changes.resolved.length" class="pst-list">
              <li v-for="c in summary.changes.resolved.slice(0, changeShown)" :key="`r${c.id}`">
                <span class="badge badge-success">fixed</span>
                <span>{{ c.title }}</span>
                <span class="pst-muted">{{ c.subject }}</span>
              </li>
              <li v-if="summary.changes.resolved_total > Math.min(summary.changes.resolved.length, changeShown)" class="pst-muted">
                and {{ summary.changes.resolved_total - Math.min(summary.changes.resolved.length, changeShown) }} more
              </li>
            </ul>
          </template>
        </section>
      </div>

      <section v-if="summary.projects.length" class="pst-panel" aria-labelledby="pst-projects-title">
        <div class="pst-panel-head"><h2 id="pst-projects-title">Projects</h2></div>
        <div class="pst-table-wrap">
          <table class="pst-table">
            <thead>
              <tr><th scope="col">Project</th><th scope="col">Score</th><th scope="col">Open findings</th></tr>
            </thead>
            <tbody>
              <tr v-for="p in summary.projects" :key="p.name">
                <td><button type="button" class="pst-btn-link" @click="search = p.name">{{ p.name }}</button></td>
                <td><strong :style="{ color: scoreColor(p.score, p.grade) }">{{ p.score }}</strong> <span class="pst-muted pst-small">{{ gradeLabel(p.score, p.grade) }}</span></td>
                <td>
                  <span class="pst-chips">
                    <span v-for="s in ['critical', 'high', 'medium', 'low']" v-show="p.counts[s]" :key="s" class="badge" :class="[severityBadge(s), `pst-sev-${s}`]">{{ p.counts[s] }} {{ s }}</span>
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="pst-panel" aria-labelledby="pst-findings-title">
        <div class="pst-panel-head">
          <h2 id="pst-findings-title">Findings</h2>
          <span v-if="refreshing" class="pst-muted pst-small" role="status"><span class="pst-spinner" aria-hidden="true"></span>Updating&hellip;</span>
        </div>

        <div class="pst-tabs" role="tablist" aria-label="Kind of finding" @keydown="onTabKey">
          <button
            v-for="t in tabs"
            :id="`pst-tab-${t}`"
            :key="t"
            type="button"
            class="pst-tab"
            role="tab"
            :aria-selected="activeTab === t ? 'true' : 'false'"
            :aria-controls="'pst-tabpanel'"
            :tabindex="activeTab === t ? 0 : -1"
            @click="tab = t"
          >
            {{ tabLabels[t] }} <span class="pst-tab-n">{{ tabTotals[t] }}</span>
          </button>
        </div>

        <div id="pst-tabpanel" role="tabpanel" :aria-labelledby="`pst-tab-${activeTab}`">
          <div class="pst-toolbar">
            <div class="pst-field pst-grow">
              <label class="pst-label" for="pst-search">Search</label>
              <input id="pst-search" v-model="search" class="pst-input" type="search" placeholder="Container, image, rule or text" autocomplete="off" />
            </div>
            <div class="pst-field">
              <label class="pst-label" for="pst-sev">Severity</label>
              <select id="pst-sev" v-model="severity" class="pst-input">
                <option value="">All</option>
                <option v-for="s in SEVERITIES" :key="s" :value="s">{{ severityLabel(s) }}</option>
              </select>
            </div>
            <div class="pst-field">
              <label class="pst-label" for="pst-status">Status</label>
              <select id="pst-status" v-model="status" class="pst-input">
                <option value="open">Open</option>
                <option value="accepted">Accepted</option>
                <option value="fixed">Fixed (last 30 days)</option>
                <option value="all">All</option>
              </select>
            </div>
            <div class="pst-field">
              <label class="pst-label" for="pst-group">Group by</label>
              <select id="pst-group" v-model="groupBy" class="pst-input">
                <option value="none">Nothing</option>
                <option value="subject">Subject</option>
                <option value="rule">Rule</option>
                <option value="project">Project</option>
              </select>
            </div>
          </div>

          <div v-if="findingsError" class="pst-notice pst-notice-error" role="alert">
            <span>Could not load the findings: {{ findingsError }}</span>
            <button type="button" class="pst-btn-link" @click="load({ silent: true })">Try again</button>
          </div>

          <div v-else-if="!visibleFindings.length" class="pst-empty">
            <h3>{{ emptyTitle }}</h3>
            <p>{{ emptyText }}</p>
          </div>

          <div v-else class="pst-table-wrap">
            <table class="pst-table pst-table-wide" aria-label="Posture findings">
              <thead>
                <tr>
                  <th scope="col">Severity</th>
                  <th scope="col">Finding</th>
                  <th scope="col">Subject</th>
                  <th scope="col">Seen</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody v-for="g in rows" :key="g.key">
                <tr v-if="g.heading" class="pst-group-row">
                  <td colspan="5">
                    {{ g.key }}
                    <span class="pst-pill">{{ g.items.length }}</span>
                    <span class="pst-chips" style="margin-left: 0.5rem">
                      <span v-for="s in ['critical', 'high', 'medium', 'low']" v-show="g.counts[s]" :key="s" class="badge" :class="[severityBadge(s), `pst-sev-${s}`]">{{ g.counts[s] }} {{ s }}</span>
                    </span>
                  </td>
                </tr>
                <template v-for="f in g.items" :key="f.id">
                  <tr :class="{ 'pst-expanded': isOpen(f.id) }">
                    <td><span class="badge" :class="[severityBadge(f.severity), `pst-sev-${f.severity}`]">{{ severityLabel(f.severity) }}</span></td>
                    <td>
                      <div class="pst-cell-title">{{ f.title }} <code>{{ f.rule_id }}</code></div>
                      <div class="pst-detail">{{ f.detail }}</div>
                    </td>
                    <td class="pst-subject">
                      <router-link v-if="f.subject_kind === 'container' && linkFor(f.subject)" :to="linkFor(f.subject)">{{ f.subject }}</router-link>
                      <span v-else-if="f.subject_kind === 'container'">{{ f.subject }}</span>
                      <span v-else-if="f.subject_kind === 'host'">Docker host</span>
                      <span v-else class="pst-mono">{{ f.subject }}</span>
                      <div v-if="f.project" class="pst-muted pst-small">Project {{ f.project }}</div>
                      <div v-if="f.subject_kind === 'image' && f.related && f.related.length" class="pst-muted pst-small">
                        Used by {{ f.related.slice(0, 3).join(', ') }}<template v-if="f.related.length > 3"> +{{ f.related.length - 3 }}</template>
                      </div>
                    </td>
                    <td class="pst-small">
                      <div :title="absolute(f.first_seen)">First seen {{ timeAgo(f.first_seen) }}</div>
                      <div v-if="f.status === 'accepted'" class="pst-pill pst-pill-warn" :title="f.accepted_reason">
                        Accepted until {{ shortDate(f.accepted_until) }}
                      </div>
                      <div v-else-if="f.status === 'fixed'" class="pst-pill" :title="absolute(f.fixed_at)">Fixed {{ timeAgo(f.fixed_at) }}</div>
                    </td>
                    <td>
                      <div class="pst-actions">
                        <template v-if="f.status === 'open'">
                          <button
                            v-if="kindOf(f) === 'op'"
                            type="button"
                            class="btn pst-btn-primary pst-btn-sm"
                            :disabled="!opAllowed(f.fix.op_id)"
                            :title="opAllowed(f.fix.op_id) ? f.fix.description || f.fix.label : 'Not permitted for your account'"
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
                          <button v-if="mayAccept" type="button" class="btn pst-btn-secondary pst-btn-sm" @click="accepting = f">Accept risk</button>
                        </template>
                        <button v-else-if="f.status === 'accepted' && mayAccept" type="button" class="btn pst-btn-secondary pst-btn-sm" :disabled="reopening === f.id" @click="reopen(f)">{{ reopening === f.id ? 'Reopening…' : 'Reopen' }}</button>
                        <button
                          type="button"
                          class="pst-btn-link"
                          :aria-expanded="isOpen(f.id) ? 'true' : 'false'"
                          :aria-controls="`pst-more-${f.id}`"
                          @click="toggle(f.id)"
                        >
                          {{ isOpen(f.id) ? 'Hide details' : 'Details' }}
                        </button>
                      </div>
                    </td>
                  </tr>
                  <tr v-if="isOpen(f.id)" :id="`pst-more-${f.id}`" class="pst-expanded">
                    <td colspan="5">
                      <div class="pst-more">
                        <div>
                          <h4>How to fix</h4>
                          <p style="margin: 0">{{ f.remediation }}</p>
                          <p v-if="f.fix && f.fix.description" class="pst-muted" style="margin: 0.4rem 0 0">{{ f.fix.description }}</p>
                        </div>
                        <div v-if="evidenceOf(f).length">
                          <h4>Evidence</h4>
                          <dl class="pst-kv">
                            <template v-for="row in evidenceOf(f)" :key="row.key">
                              <dt>{{ row.label }}</dt>
                              <dd>{{ row.value }}</dd>
                            </template>
                          </dl>
                        </div>
                        <div>
                          <h4>History</h4>
                          <dl class="pst-kv">
                            <dt>First seen</dt><dd>{{ absolute(f.first_seen) }}</dd>
                            <dt>Last seen</dt><dd>{{ absolute(f.last_seen) }}</dd>
                            <template v-if="f.fixed_at"><dt>Fixed</dt><dd>{{ absolute(f.fixed_at) }}</dd></template>
                            <template v-if="f.accepted_by">
                              <dt>Accepted by</dt><dd>{{ f.accepted_by }}</dd>
                              <dt>Until</dt><dd>{{ absolute(f.accepted_until) }}</dd>
                              <dt>Reason</dt><dd>{{ f.accepted_reason }}</dd>
                            </template>
                          </dl>
                        </div>
                      </div>
                    </td>
                  </tr>
                </template>
              </tbody>
            </table>
          </div>
          <p v-if="truncated" class="pst-muted pst-small" style="margin-bottom: 0">
            Showing the {{ findings.length }} most serious of {{ total }} findings.
          </p>
        </div>
      </section>
    </template>

    <FixDialog v-if="fixing" :finding="fixing" @close="fixing = null" @done="onFixed" />
    <AcceptDialog v-if="accepting" :finding="accepting" @close="accepting = null" @done="onAccepted" />
  </div>
</template>

<script setup>
// The posture page: the host score and its trend, what is open, what changed,
// and the findings with their remedies. Everything shown comes from the posture
// API, which already filters it by what the signed-in account may see; the
// buttons here only mirror the server's permission rules.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import { api } from '../_shared/api.js';
import { plural, timeAgo } from '../_shared/format.js';
import { sharedState, showToast } from '../../utils/sharedState';
import {
  SEVERITIES,
  canAccept,
  canScan,
  changeSummary,
  defaultTab,
  deltaLabel,
  deltaTone,
  evidenceRows,
  filterFindings,
  fixKind,
  gradeLabel,
  groupFindings,
  isInternalLink,
  safeFixLink,
  scanFeedback,
  scoreColor,
  severityBadge,
  severityLabel,
  sortFindings,
  tabCounts,
  totalOf,
  visibleTabs,
} from './postureHelpers.js';
import ScoreRing from './ScoreRing.vue';
import TrendSparkline from './TrendSparkline.vue';
import FixDialog from './FixDialog.vue';
import AcceptDialog from './AcceptDialog.vue';
import { useContainerLinks } from './useContainerLinks.js';
import './posture.css';

const POLL_MS = 60000;
const changeShown = 6;

const route = useRoute();
const { linkFor, refresh: refreshContainers } = useContainerLinks();

const summary = ref(null);
const findings = ref([]);
const total = ref(0);
const truncated = ref(false);
const operations = ref(null); // GET /api/operations, to grey out fixes the account may not run
const loading = ref(true);
const refreshing = ref(false);
const loadError = ref('');
const findingsError = ref('');
const scanning = ref(false);

const status = ref('open');
const tab = ref('');
const severity = ref('');
const search = ref(typeof route.query.subject === 'string' ? route.query.subject.slice(0, 255) : '');
const groupBy = ref('none');
const openRows = ref({});
const fixing = ref(null);
const accepting = ref(null);

const tabLabels = { container: 'Containers', image: 'Images', host: 'Host' };
const emptyPasses = {
  container: 'Every container you can see passes the checks.',
  image: 'Every image in use that you can see passes the checks.',
  host: 'The Docker host passes the checks.',
};

const user = computed(() => sharedState.currentUser);
const mayScan = computed(() => canScan(user.value));
const mayAccept = computed(() => canAccept(user.value));
const hostVisible = computed(() => !!summary.value?.host_visible);
const tabs = computed(() => visibleTabs(hostVisible.value));
const tabTotals = computed(() => tabCounts(findings.value));
const activeTab = computed(() => (tabs.value.includes(tab.value) ? tab.value : defaultTab(tabTotals.value, tabs.value)));

const countSeverities = computed(() => {
  const list = ['critical', 'high', 'medium', 'low'];
  if (summary.value?.counts?.info) list.push('info');
  return list;
});
const openTotal = computed(() => totalOf(summary.value?.counts));

const evaluatedText = computed(() => {
  if (!summary.value) return '';
  if (summary.value.evaluating) return 'An evaluation is running now.';
  return summary.value.evaluated_at ? `Last evaluated ${timeAgo(summary.value.evaluated_at)}.` : 'No evaluation has run yet.';
});
const deltaText = computed(() => deltaLabel(summary.value?.delta));

const visibleFindings = computed(() =>
  sortFindings(filterFindings(findings.value, { category: activeTab.value, severity: severity.value, search: search.value })),
);
const rows = computed(() => {
  if (groupBy.value === 'none') return [{ key: 'all', heading: false, items: visibleFindings.value }];
  return groupFindings(visibleFindings.value, groupBy.value).map((g) => ({ ...g, heading: true }));
});

const filtering = computed(() => !!(severity.value || search.value.trim()));
const emptyTitle = computed(() => {
  if (filtering.value) return 'No findings match these filters';
  if (status.value === 'open') return summary.value?.evaluated_at ? 'No open findings' : 'Nothing evaluated yet';
  return 'No findings';
});
const emptyText = computed(() => {
  if (filtering.value) return 'Clear the search or the severity filter to see more.';
  if (status.value === 'open') {
    if (!summary.value?.evaluated_at) return 'The first evaluation runs shortly after LightHouse starts. Administrators can start one with Scan now.';
    return emptyPasses[activeTab.value];
  }
  return 'There is nothing with this status.';
});

const opAllowed = (opId) => {
  if (!operations.value) return true;
  const op = operations.value.find((o) => o.id === opId);
  return op ? op.can_run !== false : true;
};

const kindOf = (f) => fixKind(f.fix);
const isInternal = (url) => isInternalLink(url);
const linkAttrs = (url) => {
  const safe = safeFixLink(url);
  return isInternalLink(safe) ? { to: safe } : { href: safe, target: '_blank', rel: 'noopener noreferrer' };
};
const evidenceOf = (f) => evidenceRows(f.evidence);
const isOpen = (id) => !!openRows.value[id];
const toggle = (id) => {
  openRows.value = { ...openRows.value, [id]: !openRows.value[id] };
};
const toggleSeverity = (s) => {
  severity.value = severity.value === s ? '' : s;
};

const absolute = (value) => {
  const t = Date.parse(value);
  return Number.isNaN(t) ? '' : new Date(t).toLocaleString();
};
const shortDate = (value) => {
  const t = Date.parse(value);
  return Number.isNaN(t) ? '' : new Date(t).toLocaleDateString();
};

let timers = [];
let poll = null;
let alive = true;
let loadSeq = 0;

// load fetches the summary and the findings together. A silent load keeps what
// is on screen while it runs (polling, filter changes, after an action). Only
// the latest request may update the page, so a slow older answer cannot
// replace newer data (for example after switching the status filter).
const load = async ({ silent = false } = {}) => {
  const seq = ++loadSeq;
  if (silent) refreshing.value = true;
  else loading.value = true;
  refreshContainers();
  const [sum, list] = await Promise.all([api('/api/posture/summary'), api(`/api/posture/findings?status=${encodeURIComponent(status.value)}&limit=500`)]);
  if (!alive || seq !== loadSeq) return;
  if (sum.ok) {
    summary.value = sum.data;
    loadError.value = '';
  } else if (!summary.value) {
    loadError.value = sum.error;
  }
  if (list.ok) {
    findings.value = list.data.findings || [];
    total.value = list.data.total || findings.value.length;
    truncated.value = !!list.data.truncated;
    findingsError.value = '';
  } else {
    findingsError.value = list.error;
  }
  loading.value = false;
  refreshing.value = false;
};

const loadOperations = async () => {
  const res = await api('/api/operations');
  if (alive && res.ok && Array.isArray(res.data)) operations.value = res.data;
};

const scanNow = async () => {
  if (scanning.value) return;
  scanning.value = true;
  const res = await api('/api/posture/scan', { method: 'POST' });
  scanning.value = false;
  const feedback = scanFeedback(res);
  showToast(feedback.title, feedback.message, feedback.type);
  if (res.ok || res.status === 409) await load({ silent: true });
};

const reopening = ref(0);
const reopen = async (f) => {
  if (reopening.value) return;
  reopening.value = f.id;
  const res = await api(`/api/posture/findings/${encodeURIComponent(f.id)}/unaccept`, { method: 'POST' });
  reopening.value = 0;
  if (res.ok) showToast('Reopened', `${f.title} on ${f.subject} is open again.`, 'success');
  else showToast('Could not reopen', res.error, 'error');
  await load({ silent: true });
};

const onAccepted = async () => {
  accepting.value = null;
  showToast('Risk accepted', 'The finding is out of the score until the acceptance expires.', 'success');
  await load({ silent: true });
};

// After a fix the daemon emits an update event and the worker re-evaluates the
// container a few seconds later, so look again then.
const onFixed = async ({ message }) => {
  fixing.value = null;
  showToast('Fix applied', message, 'success');
  await load({ silent: true });
  timers.push(setTimeout(() => load({ silent: true }), 5000));
};

const onTabKey = (event) => {
  const list = tabs.value;
  const i = list.indexOf(activeTab.value);
  let next = -1;
  if (event.key === 'ArrowRight') next = (i + 1) % list.length;
  else if (event.key === 'ArrowLeft') next = (i - 1 + list.length) % list.length;
  else if (event.key === 'Home') next = 0;
  else if (event.key === 'End') next = list.length - 1;
  if (next < 0) return;
  event.preventDefault();
  tab.value = list[next];
  timers.push(setTimeout(() => document.getElementById(`pst-tab-${list[next]}`)?.focus(), 0));
};

onMounted(() => {
  load();
  loadOperations();
  poll = setInterval(() => {
    if (!document.hidden && !fixing.value && !accepting.value) load({ silent: true });
  }, POLL_MS);
});

watch(status, () => load({ silent: true }));

onBeforeUnmount(() => {
  alive = false;
  clearInterval(poll);
  timers.forEach(clearTimeout);
  timers = [];
});
</script>
