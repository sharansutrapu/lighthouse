<template>
  <article
    class="inbox-card"
    :class="{ 'is-acked': item.status === 'acked', 'is-resolved': item.status === 'resolved' }"
    :data-severity="severity"
    :aria-labelledby="titleId"
  >
    <header class="inbox-card-head">
      <span class="badge" :class="inboxSeverityClass(severity)">{{ SEVERITY_LABELS[severity] }}</span>
      <h3 :id="titleId" class="inbox-card-title">{{ item.title }}</h3>
      <div class="inbox-chips">
        <span v-if="subject" class="inbox-chip" :title="`Subject: ${subject}`">{{ subject }}</span>
        <span v-if="showNode" class="inbox-chip">node {{ item.node_id }}</span>
        <span v-if="item.status === 'acked'" class="inbox-chip">
          Acknowledged{{ item.acked_by ? ` by ${item.acked_by}` : '' }}
        </span>
        <span v-if="item.status === 'snoozed'" class="inbox-chip" :title="item.snoozed_until || ''">
          Snoozed, wakes {{ timeUntil(item.snoozed_until) }}
        </span>
        <span v-if="item.status === 'resolved'" class="inbox-chip" :title="item.resolved_at || ''">
          Resolved {{ timeAgo(item.resolved_at) }}
        </span>
      </div>
    </header>

    <p v-if="item.detail" class="inbox-why">{{ item.detail }}</p>

    <dl v-if="evidence.length" class="inbox-evidence" aria-label="Evidence">
      <div v-for="e in evidence" :key="e.key">
        <dt>{{ e.label }}</dt>
        <dd :title="e.title || undefined">{{ e.value }}</dd>
      </div>
    </dl>

    <div class="inbox-meta">
      <span>{{ seenSummary(item) }}</span>
      <span v-if="item.resolve_note">Note: {{ item.resolve_note }}</span>
    </div>

    <footer v-if="actions.length || item.status !== 'resolved'" class="inbox-actions">
      <div v-if="actions.length" class="inbox-actions-group" role="group" aria-label="Next steps">
        <template v-for="(action, index) in actions" :key="index">
          <button
            v-if="action.op_id"
            type="button"
            class="inbox-btn inbox-btn--primary"
            :disabled="busy || action.can_run === false"
            :title="action.can_run === false ? 'Your account may not run this operation' : `Preview and run ${action.op_id}`"
            @click="$emit('run-action', item, action)"
          >
            {{ action.label }}
          </button>
          <router-link v-else :to="action.url" class="inbox-btn">{{ action.label }}</router-link>
        </template>
      </div>

      <div v-if="item.status !== 'resolved'" class="inbox-actions-group" role="group" aria-label="Manage this item">
        <button v-if="item.status === 'open'" type="button" class="inbox-btn" :disabled="busy" @click="$emit('ack', item)">
          Acknowledge
        </button>
        <button v-if="item.status === 'snoozed'" type="button" class="inbox-btn" :disabled="busy" @click="$emit('unsnooze', item)">
          Wake now
        </button>
        <label :for="snoozeId" class="inbox-sr-only">Snooze {{ item.title }}</label>
        <select :id="snoozeId" class="inbox-select" :disabled="busy" @change="onSnooze">
          <option value="">{{ item.status === 'snoozed' ? 'Snooze again…' : 'Snooze…' }}</option>
          <option v-for="o in SNOOZE_OPTIONS" :key="o.id" :value="o.id">{{ o.label }}</option>
        </select>
        <button type="button" class="inbox-btn" :disabled="busy" @click="$emit('resolve', item)">Resolve</button>
      </div>
    </footer>
  </article>
</template>

<script setup>
// One item of the inbox: what is wrong, why it matters, the evidence, how long
// it has been going on, and the one-click next steps. The card only reports what
// the person chose; the page performs the calls.
import { computed } from 'vue';
import { timeAgo } from '../_shared/format.js';
import { sharedState } from '../../utils/sharedState';
import {
  SEVERITY_LABELS,
  SNOOZE_OPTIONS,
  evidenceEntries,
  inboxSeverityClass,
  normalizeSeverity,
  seenSummary,
  subjectLabel,
  timeUntil,
  usableActions,
} from './inboxHelpers.js';
import './inbox.css';

const props = defineProps({
  item: { type: Object, required: true },
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(['ack', 'snooze', 'unsnooze', 'resolve', 'run-action']);

const titleId = computed(() => `inbox-item-${props.item.id}-title`);
const snoozeId = computed(() => `inbox-item-${props.item.id}-snooze`);
const severity = computed(() => normalizeSeverity(props.item.severity));
const subject = computed(() => subjectLabel(props.item));
const evidence = computed(() => evidenceEntries(props.item.evidence));
const actions = computed(() => usableActions(props.item));

// In a cluster the node an item belongs to matters; on a single host it is noise.
const showNode = computed(() => sharedState.deploymentMode === 'hub' && !!props.item.node_id);

const onSnooze = (event) => {
  const optionId = event.target.value;
  event.target.value = '';
  if (optionId) emit('snooze', props.item, optionId);
};
</script>
