<template>
  <div class="ce-result" role="status" aria-live="polite">
    <div class="ce-result-head">
      <span class="badge" :class="BADGE[result.state] || 'badge-dim'">{{ BADGE_TEXT[result.state] || result.state }}</span>
      <h3>{{ result.title }}</h3>
    </div>
    <p v-if="result.message && result.state !== 'rolled_back'" class="ce-muted">{{ result.message }}</p>

    <div v-if="result.state === 'rolled_back'" class="ce-banner ce-banner-warn">
      <strong>Why it was rolled back</strong>
      {{ result.reason || result.message }}
      <pre v-if="result.healthOutput" class="ce-pre" aria-label="Last health check output">{{ result.healthOutput }}</pre>
      <p class="ce-hint">
        The new container was removed and the old one runs again with its previous configuration. Your edits are still in the form.
      </p>
    </div>

    <div v-else-if="result.state === 'rollback_failed'" class="ce-banner ce-banner-error">
      <strong>Check this container now</strong>
      The change failed and putting the old container back did not fully work, so it may be stopped or under a different
      name (such as <code>{{ subject }}-lh-old-…</code>). An item has been raised in the attention list.
    </div>

    <ul v-if="result.warnings.length" class="ce-findings" aria-label="Warnings">
      <li v-for="warning in result.warnings" :key="warning" class="ce-finding">
        <span class="badge badge-warning">warn</span>
        <span>{{ warning }}</span>
      </li>
    </ul>

    <ul v-if="result.findings.length" class="ce-findings" aria-label="Checks">
      <li v-for="finding in result.findings" :key="`${finding.code}-${finding.message}`" class="ce-finding">
        <span class="badge" :class="severityClass(finding.severity)">{{ finding.severity }}</span>
        <span>{{ finding.message }}</span>
      </li>
    </ul>

    <dl v-if="result.state === 'applied' && (result.newId || result.previousName)">
      <template v-if="result.newId">
        <dt>New container</dt>
        <dd><code>{{ result.newId.slice(0, 12) }}</code></dd>
      </template>
      <template v-if="result.previousName">
        <dt>Old container kept as</dt>
        <dd><code>{{ result.previousName }}</code> (stopped)</dd>
      </template>
    </dl>
  </div>
</template>

<script setup>
// What happened to a request that changed a container: the outcome, why a
// change was rolled back, and any checks or warnings the server reported.
import { severityClass } from '../_shared/format.js';
import './editor.css';

defineProps({
  result: { type: Object, required: true },
  subject: { type: String, default: '' },
});

const BADGE = {
  applied: 'badge-success', noop: 'badge-dim', dry_run: 'badge-dim', rolled_back: 'badge-warning',
  rollback_failed: 'badge-error', blocked: 'badge-error', denied: 'badge-error', failed: 'badge-error',
};
const BADGE_TEXT = {
  applied: 'done', noop: 'no change', dry_run: 'dry run', rolled_back: 'rolled back',
  rollback_failed: 'needs attention', blocked: 'blocked', denied: 'not allowed', failed: 'failed',
};
</script>
