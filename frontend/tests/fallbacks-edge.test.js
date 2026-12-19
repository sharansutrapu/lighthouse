import './helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { defineComponent, h, nextTick, onMounted, ref, toRef } from 'vue';
import { mount } from '@vue/test-utils';
import { api } from '../src/features/_shared/api.js';
import { refreshSession } from '../src/utils/authRefresh.js';
import { secureStorage } from '../src/utils/storage.js';
import { filterCatalogTemplates } from '../src/features/catalog/catalogHelpers.js';
import { buildSpokeSnippets, filterNodes } from '../src/features/fleet/nodesLogic.js';
import { policyDecisionSummary } from '../src/features/policy/helpers.js';
import { filterSuppressions, suppressionBody } from '../src/features/supply/scanLogic.js';
import { groupContainersByStack } from '../src/features/ux/containerTableHelpers.js';
import {
  buildWindowPayload,
  ruleFormFrom,
  validateOperationParams,
  validateRuleForm,
  validateScheduleForm,
  validateWindowForm,
} from '../src/features/automation/forms.js';
import { useDialogKeys } from '../src/features/alerting/dialogFocus.js';
import { useModalA11y } from '../src/composables/useModalA11y.js';
import { mockApi, flush } from './helpers/mockApi.js';
import { resetDom } from './helpers/dom.js';

const wrappers = [];
afterEach(() => {
  while (wrappers.length) wrappers.pop().unmount();
  resetDom();
});

test('api() with timeoutMs 0 never times out and still returns the answer', async () => {
  const mocked = mockApi({ 'GET /api/x': { body: { a: 1 } } });
  try {
    assert.deepEqual(await api('/api/x', { timeoutMs: 0 }), { ok: true, status: 200, data: { a: 1 }, error: '' });
  } finally {
    mocked.restore();
  }
});

test('a refresh answered with 200 but a body that is not JSON counts as unavailable, not as a new session', async () => {
  const mocked = mockApi({ 'POST /api/token/refresh': { text: 'gateway hiccup' } });
  secureStorage.setItem('refresh_token', 'r');
  try {
    assert.equal(await refreshSession('t'), 'unavailable');
    assert.equal(secureStorage.getItem('token'), null);
  } finally {
    mocked.restore();
    secureStorage.removeItem('refresh_token');
  }
});

test('catalog search copes with templates that lack a description, slug or name', () => {
  const templates = [{ name: 'Only name' }, { slug: 'only-slug' }, { description: 'only description' }];
  assert.deepEqual(filterCatalogTemplates(templates, { query: 'only' }).length, 3);
  assert.deepEqual(filterCatalogTemplates(templates, { query: 'slug' }), [{ slug: 'only-slug' }]);
  assert.deepEqual(filterCatalogTemplates(templates, { query: 'description' }), [{ description: 'only description' }]);
});

test('node search copes with nodes without an id, and spoke snippets fall back to the default image for an empty one', () => {
  assert.deepEqual(filterNodes([{ display_name: 'Rack' }, { id: 'a' }], { search: 'rack' }).map((n) => n.display_name), ['Rack']);
  assert.match(buildSpokeSnippets({ nodeName: 'n', image: '' }).dockerRun, /ghcr\.io\/lighthouse\/lighthouse:latest$/);
  assert.match(buildSpokeSnippets({ nodeName: 'n', image: null }).compose, /image: ghcr\.io\/lighthouse\/lighthouse:latest/);
});

test('policy decision summary pluralises warnings that accompany an approval requirement', () => {
  assert.equal(policyDecisionSummary({ decision: 'require_approval', approval_triggers: [1], warnings: [1, 2] }), 'Requires approval (1 rule) (+2 warnings).');
});

test('suppression filters and bodies cope with sparse rows and forms', () => {
  const rows = [{ vuln_id: 'CVE-1' }, { vuln_id: 'CVE-2', scope: 'image', image: 'nginx' }, { scope: 'global', reason: 'r' }];
  assert.deepEqual(filterSuppressions(rows, { scope: 'image' }).map((s) => s.vuln_id), ['CVE-2']);
  assert.equal(filterSuppressions(rows, { query: 'nginx' }).length, 1);
  assert.equal(filterSuppressions(rows, { query: 'cve-1' }).length, 1);
  assert.equal(filterSuppressions(rows, { query: '-' }).length, 2, 'rows without most text fields are still searched safely');
  assert.equal(filterSuppressions(rows, { query: 'r' }).map((s) => s.reason).join(), 'r');
  assert.deepEqual(suppressionBody({ vulnId: 'cve-3', reason: 'because', days: 5, image: 'nginx' }), { vuln_id: 'CVE-3', scope: 'image', reason: 'because', expires_in_days: 5, image: 'nginx' });
});

test('stack groups are ordered with standalone containers last whatever order they arrive in', () => {
  const stacks = [{ name: 'a1', stack: 'a' }, { name: 'b1', stack: 'b' }, { name: 'c1', stack: 'c' }];
  const solo = { name: 'solo' };
  for (const input of [[solo, ...stacks], [...stacks, solo], [stacks[2], solo, stacks[0], stacks[1]], [stacks[1], stacks[0], solo, stacks[2]]]) {
    assert.deepEqual(groupContainersByStack(input).map((g) => g.stack), ['a', 'b', 'c', 'Standalone']);
  }
});

test('automation forms fill in blanks for missing text, labels and trigger types', () => {
  const unknownTrigger = ruleFormFrom({ trigger_type: 'mystery' });
  assert.deepEqual(unknownTrigger.trigger_params, {});
  const bareParam = { id: 'op', params: [{ name: 'n', type: 'int' }, { name: 'm', type: 'int' }] };
  assert.equal(validateOperationParams(bareParam, { n: '{{node}}' }, { allowPlaceholders: true }).n, 'n needs a fixed value, not a placeholder.');
  assert.equal(validateOperationParams(bareParam, { m: 'x' }).m, 'm must be a whole number.');
  const good = { trigger_type: 'oom', action_kind: 'notify', cooldown_seconds: 60, max_attempts_per_hour: 1, breaker_threshold: 1 };
  assert.equal(validateRuleForm({ ...good, name: 'n' }).ok, true, 'a message that was never typed is fine');
  assert.match(validateRuleForm({ ...good }).errors.name, /^Give it a name/, 'so is a name that was never typed, as an error');
  assert.equal(validateScheduleForm({ name: 'n', cron_expr: '* * * * *', timezone: 'UTC', missed_run_policy: 'skip', op_id: 'op', params: { api_key: null } }, { operations: [{ id: 'op', can_run: true }] }).ok, true);
  const window = { name: 'w', suppress_alerts: true, recurring: false, starts_at: '', ends_at: '' };
  assert.equal(validateWindowForm({ ...window, scope_kind: 'container_pattern' }).errors.pattern, 'Enter a container pattern.');
  assert.match(validateWindowForm({ ...window, scope_kind: 'label_env' }).errors.pattern, /^Use 1-40 letters/);
  assert.equal(buildWindowPayload({ scope_kind: 'all', recurring: true }).cron_expr, '');
});

// A stand-in dialog whose root element is chosen by the test.
function mountWith(hook, { buttons = 3, root = 'own', props = {} } = {}) {
  const opener = document.createElement('button');
  opener.id = 'opener';
  document.body.appendChild(opener);
  opener.focus();
  const wrapper = mount(defineComponent({
    props: { open: { type: Boolean, default: true }, onClose: { type: Function, default: () => {} } },
    setup(p) {
      const own = ref(null);
      const rootRef = root === 'missing' ? ref(null) : own;
      hook(toRef(p, 'open'), rootRef, () => p.onClose());
      return () => h('div', { ref: own, id: 'dlg', tabindex: '-1' }, Array.from({ length: buttons }, (_, i) => h('button', { id: `b${i}`, ...(props.hidden === i ? { 'data-hidden': '1' } : {}) }, `b${i}`)));
    },
  }), { attachTo: document.body, props: props.component });
  wrappers.push(wrapper);
  return { wrapper, opener };
}
const press = (key, init = {}) => {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  document.dispatchEvent(event);
  return event;
};

test('useDialogKeys ignores keys while its root element is not available', async () => {
  let closed = 0;
  mountWith(useDialogKeys, { root: 'missing', props: { component: { onClose: () => { closed += 1; } } } });
  await nextTick();
  press('Escape');
  press('Tab');
  assert.equal(closed, 0);
});

test('useModalA11y: a modal without a root element has nothing to focus and Tab is harmless', async () => {
  let closed = 0;
  mountWith(useModalA11y, { root: 'missing', props: { component: { onClose: () => { closed += 1; } } } });
  await flush();
  assert.equal(document.activeElement?.id, 'opener', 'focus stays where it was');
  const tab = press('Tab');
  assert.equal(tab.defaultPrevented, true, 'with nothing to focus, Tab is held in place');
  press('Escape');
  assert.equal(closed, 1);
});

test('useModalA11y: focus that already moved into the modal is not stolen by the first control', async () => {
  const Focusing = defineComponent({
    setup() {
      const root = ref(null);
      useModalA11y(() => true, () => root.value, () => {});
      onMounted(() => document.getElementById('second').focus());
      return () => h('div', { ref: root }, [h('button', { id: 'first' }, '1'), h('input', { id: 'second' })]);
    },
  });
  wrappers.push(mount(Focusing, { attachTo: document.body }));
  await flush();
  assert.equal(document.activeElement?.id, 'second');
});

test('useModalA11y: a control that is not rendered is skipped by Tab unless it is the one holding focus', async () => {
  const { opener } = mountWith(useModalA11y, { buttons: 3 });
  await flush();
  const hide = (id) => Object.defineProperty(document.getElementById(id), 'offsetParent', { configurable: true, value: null });
  hide('b1');
  document.getElementById('b2').focus();
  assert.equal(press('Tab').defaultPrevented, true);
  assert.equal(document.activeElement.id, 'b0');
  assert.equal(press('Tab', { shiftKey: true }).defaultPrevented, true);
  assert.equal(document.activeElement.id, 'b2', 'the hidden middle control is not part of the cycle');

  hide('b0');
  document.getElementById('b0').focus();
  assert.equal(press('Tab', { shiftKey: true }).defaultPrevented, true, 'the hidden but focused control counts as the first');
  assert.equal(document.activeElement.id, 'b2');
  opener.remove();
});
