<template>
  <aside class="ce-changes" aria-labelledby="ce-changes-title">
    <div class="ce-changes-head">
      <h2 id="ce-changes-title">Changes</h2>
      <span v-if="planning" class="ce-spinner" role="status" aria-label="Checking the changes"></span>
      <span v-else-if="plan && plan.changes.length" class="badge badge-dim">{{ plural(plan.changes.length, 'change') }}</span>
    </div>

    <div class="ce-changes-body" aria-live="polite">
      <p v-if="readOnly" class="ce-banner ce-banner-info">This container cannot be edited here.</p>
      <p v-else-if="!dirty" class="ce-muted">
        Nothing has changed yet. Edit a field and the exact changes appear here, with their risk, before anything is applied.
      </p>

      <template v-else>
        <div v-if="problems.length" class="ce-banner ce-banner-error">
          <strong>Fix {{ plural(problems.length, 'problem') }} to see the changes</strong>
          <ul class="ce-problems">
            <li v-for="problem in problems.slice(0, 6)" :key="problem.path">{{ problem.message }}</li>
            <li v-if="problems.length > 6">and {{ problems.length - 6 }} more</li>
          </ul>
        </div>

        <div v-else-if="dangers.length" class="ce-banner ce-banner-error">
          <strong>Only an administrator can make these changes</strong>
          <ul class="ce-problems">
            <li v-for="danger in dangers" :key="danger.key">{{ capitalize(danger.reason) }}.</li>
          </ul>
        </div>

        <div v-else-if="planError" class="ce-banner ce-banner-error">
          <strong>{{ PLAN_ERROR_TITLES[planError.kind] || 'The changes could not be checked' }}</strong>
          {{ planError.message }}
        </div>

        <template v-else-if="plan">
          <div class="ce-changes-content" :class="{ 'ce-changes-stale': !planCurrent }">
            <p v-if="verdict.mode === 'none'" class="ce-mode">Your edits do not change anything: the container already has these values.</p>
            <p v-else class="ce-mode" :class="verdict.mode">{{ MODE_TEXT[verdict.mode] }}</p>
            <ChangeList :changes="plan.changes" />
            <ul v-if="plan.findings.length" class="ce-findings" aria-label="Checks before applying">
              <li v-for="finding in plan.findings" :key="`${finding.code}-${finding.message}`" class="ce-finding">
                <span class="badge" :class="severityClass(finding.severity)">{{ finding.severity }}</span>
                <span>{{ finding.message }}</span>
              </li>
            </ul>
          </div>

          <label v-if="info.anonymous_volumes.length && verdict.mode !== 'in_place'" class="ce-check">
            <input
              type="checkbox"
              :checked="acceptAnonymousLoss"
              @change="$emit('update:acceptAnonymousLoss', $event.target.checked)"
            />
            <span>
              Leave the data in the anonymous {{ info.anonymous_volumes.length === 1 ? 'volume' : 'volumes' }}
              ({{ info.anonymous_volumes.map((v) => v.target).join(', ') }}) behind. The new container gets empty ones.
            </span>
          </label>
          <label v-if="verdict.overridable && info.can_force" class="ce-check">
            <input type="checkbox" :checked="force" @change="$emit('update:force', $event.target.checked)" />
            <span>Administrator override: apply even though the check above blocks it.</span>
          </label>
        </template>

        <p v-else class="ce-muted">Checking the changes…</p>
      </template>
    </div>

    <div class="ce-changes-foot">
      <button type="button" class="ce-btn ce-btn-primary" :disabled="!canApply" @click="$emit('apply')">{{ applyLabel }}</button>
      <button type="button" class="ce-btn ce-btn-secondary" :disabled="!dirty" @click="$emit('reset')">Discard changes</button>
      <p v-if="footNote" class="ce-hint">{{ footNote }}</p>
    </div>
  </aside>
</template>

<script setup>
// The persistent Changes panel: the live diff of the form against the running
// container, the checks the server ran, and the Apply button.
import { computed } from 'vue';
import { plural, severityClass } from '../_shared/format.js';
import { MODE_TEXT } from './editorChanges.js';
import ChangeList from './ChangeList.vue';
import './editor.css';

const props = defineProps({
  plan: { type: Object, default: null },
  planning: { type: Boolean, default: false },
  planCurrent: { type: Boolean, default: false },
  planError: { type: Object, default: null },
  verdict: { type: Object, required: true },
  problems: { type: Array, default: () => [] },
  dangers: { type: Array, default: () => [] },
  dirty: { type: Boolean, default: false },
  canApply: { type: Boolean, default: false },
  readOnly: { type: Boolean, default: false },
  info: { type: Object, required: true },
  acceptAnonymousLoss: { type: Boolean, default: false },
  force: { type: Boolean, default: false },
});
defineEmits(['apply', 'reset', 'update:acceptAnonymousLoss', 'update:force']);

const PLAN_ERROR_TITLES = {
  validation: 'The server rejected a value',
  dangerous: 'Only an administrator can make these changes',
  forbidden: 'Not permitted',
  not_found: 'Container not found',
  remote: 'Remote containers cannot be edited yet',
};

const capitalize = (text) => (text ? text[0].toUpperCase() + text.slice(1) : '');

const applyLabel = computed(() => {
  if (props.verdict.mode === 'in_place') return 'Review and apply (no restart)';
  if (props.verdict.mode === 'recreate') return 'Review and recreate';
  return 'Apply changes';
});

const footNote = computed(() => {
  if (props.readOnly || props.canApply) return '';
  if (!props.dirty) return 'Make a change to enable Apply.';
  if (props.problems.length) return 'Fix the problems above first.';
  if (props.dangers.length) return 'Remove the settings only an administrator may add.';
  if (props.planError) return 'The changes could not be checked.';
  if (props.planning || !props.planCurrent) return 'Checking the changes…';
  if (props.verdict.mode === 'none') return 'There is nothing to apply.';
  if (props.verdict.blocked) {
    return props.verdict.overridable && !props.info.can_force
      ? 'This check blocks the change; an administrator can override it.'
      : 'Resolve the blocking checks first.';
  }
  return '';
});
</script>
