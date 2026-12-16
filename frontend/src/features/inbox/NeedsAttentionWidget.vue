<template>
  <section v-if="visible" class="inbox-widget animate-slide-up" aria-labelledby="needs-attention-title">
    <div class="inbox-widget-head">
      <h2 id="needs-attention-title">
        Needs attention
        <span class="badge badge-error" :aria-label="`${total} open`">{{ total }}</span>
      </h2>
      <div class="inbox-chips" role="group" aria-label="Open items by severity">
        <span v-for="c in chips" :key="c.severity" class="inbox-chip">{{ c.count }} {{ c.label.toLowerCase() }}</span>
      </div>
      <router-link to="/inbox" class="inbox-btn inbox-btn--primary">Open inbox</router-link>
    </div>

    <ul class="inbox-widget-rows">
      <li v-for="item in top" :key="item.id" class="inbox-widget-row">
        <span class="badge" :class="inboxSeverityClass(item.severity)">{{ SEVERITY_LABELS[normalizeSeverity(item.severity)] }}</span>
        <router-link to="/inbox" class="inbox-widget-title">{{ item.title }}</router-link>
        <span v-if="subjectLabel(item)" class="inbox-chip">{{ subjectLabel(item) }}</span>
        <span class="inbox-meta">{{ timeAgo(item.last_seen) }}</span>
      </li>
    </ul>

    <p v-if="total > top.length" class="inbox-widget-foot">
      and {{ total - top.length }} more in the <router-link to="/inbox">inbox</router-link>
    </p>
  </section>
</template>

<script setup>
// Dashboard slot "dashboard-top": the five most urgent open items. It shows
// nothing while the inbox is empty (or has not loaded), so a healthy system
// keeps a clean dashboard; the Inbox stays reachable from the sidebar.
import { computed } from 'vue';
import { timeAgo } from '../_shared/format.js';
import { inboxState } from './inboxStore.js';
import {
  SEVERITY_LABELS,
  inboxSeverityClass,
  normalizeSeverity,
  openTotal,
  severityCounts,
  subjectLabel,
} from './inboxHelpers.js';
import './inbox.css';

const total = computed(() => openTotal(inboxState.summary));
const top = computed(() => (inboxState.summary?.top || []).slice(0, 5));
const chips = computed(() => severityCounts(inboxState.summary).filter((c) => c.count > 0));
const visible = computed(() => inboxState.loaded && total.value > 0);
</script>
