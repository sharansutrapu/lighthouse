import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import CrashDetailView from '../../../src/features/crashes/CrashDetailView.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, settle, signIn, signOut, text } from './_helpers.js';

const Blank = { render: () => null };
let api;
let wrapper;
let router;

const ago = (ms) => new Date(Date.now() - ms).toISOString();
const MiB = 1024 * 1024;
const report = (over = {}) => ({
  id: 9,
  container_name: 'web',
  container_id: 'sha256:abcdef0123456789abcdef',
  image: 'nginx:1.27',
  node_id: 'node-2',
  project: 'shop',
  reason: 'oom',
  oom_killed: true,
  exit_code: 137,
  signal: 'SIGKILL',
  loop_count: 3,
  uptime_seconds: 125,
  restart_count: 4,
  last_memory: 400 * MiB,
  memory_limit: 512 * MiB,
  last_cpu: 91.234,
  image_id: 'sha256:1234567890abcdef1234',
  config_hash: 'cfgcfgcfgcfgcfg',
  docker_error: 'cannot allocate memory',
  started_at: ago(3 * 3600_000),
  finished_at: ago(10 * 60_000),
  created_at: ago(9 * 60_000),
  changed_since_last_run: true,
  prev_config_hash: 'other',
  explanation: { title: 'It ran out of memory', summary: 'The kernel killed it.', steps: ['Raise the limit', 'Look for leaks'] },
  samples: [{ t: ago(300_000), cpu: 10, memory: 100 * MiB }, { t: ago(240_000), cpu: 50, memory: 250 * MiB }, { t: ago(180_000), cpu: 91, memory: 400 * MiB }],
  recent_changes: [{ kind: 'operation', action: 'container.restart', status: 'succeeded', actor: 'alice', time: ago(15 * 60_000), summary: 'restarted web' }],
  health: { status: 'unhealthy', failing_streak: 3, log: [{ exit_code: 1, end: ago(11 * 60_000), output: 'curl: refused' }, { exit_code: 0, end: ago(12 * 60_000), output: '' }] },
  logs: 'line one\nline two\nline three\n',
  logs_truncated: true,
  env_keys: ['PATH', 'DB_HOST'],
  ...over,
});
const containers = [{ id: 'c-web-new', name: 'web' }, { id: 'c-remote', name: 'web', is_remote: true }];

async function setup({ id = '9', routes = {}, user = null, perm = false } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  sharedState.currentUser = user;
  sharedState.envRestartPermission = perm;
  api = mockApi({
    'GET /api/crashes/:id': { body: report() },
    'GET /api/containers': { body: containers },
    'POST /api/operations/container.restart/run': (req) => (req.json.dry_run
      ? { body: { run: { status: 'dry_run' }, plan: 'Would restart web', findings: [{ severity: 'warn', message: 'Has 3 dependants' }] } }
      : { body: { run: { status: 'succeeded' }, result: { message: 'Restarted web' } } }),
    'DELETE /api/crashes/:id': { status: 204 },
    ...routes,
  });
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/crashes', component: Blank },
      { path: '/crashes/:id', component: CrashDetailView },
      { path: '/containers/:id', component: Blank },
    ],
  });
  router.push(`/crashes/${id}`);
  await router.isReady();
  wrapper = mount({ render: () => null }, { attachTo: document.body });
  wrapper.unmount();
  wrapper = mount(CrashDetailView, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}
const admin = { id: 1, is_admin: true };
const section = (label) => $(`section[aria-label="${label}"]`);
const restartButton = () => button('Restart…');
const calls = (method, path) => api.callsTo(method, path);

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('CrashDetailView shows a loading state, then loads the report by id', async () => {
  const gate = deferred();
  await setup({ routes: { 'GET /api/crashes/:id': async () => { await gate.promise; return { body: report() }; } } });
  assert.equal($('[role="status"]').textContent, 'Loading crash report…');
  assert.equal($('h1'), null);
  gate.resolve();
  await settle();
  assert.equal($('[role="status"]'), null);
  assert.equal(calls('GET', '/api/crashes/9').length, 1);
  assert.equal(calls('GET', '/api/crashes/9')[0].headers.authorization.startsWith('Bearer '), true);
  assert.equal($('.cr-back').getAttribute('href'), '/crashes');
});

test('CrashDetailView headlines the container, what happened and how it ended', async () => {
  await setup();
  assert.match(text($('h1')), /^web Out of memory3× in 10 min$/);
  assert.ok($('h1 .badge-error'));
  assert.match(text($('.subtitle')), /^Exit 137 \(SIGKILL\) · 9m ago ·/);
  assert.equal($('.cr-head .cr-sub').textContent.replace(/\s+/g, ' ').trim(), 'nginx:1.27 · node node-2 · project shop');
});

test('CrashDetailView explains the crash with its steps and what changed since the last one', async () => {
  await setup();
  const explain = $('#cr-explain-h').parentElement;
  assert.equal($('#cr-explain-h').textContent, 'It ran out of memory');
  assert.equal($('.cr-summary').textContent, 'The kernel killed it.');
  assert.deepEqual($$('.cr-steps li').map((li) => li.textContent), ['Raise the limit', 'Look for leaks']);
  assert.equal($('[role="note"].cr-warn', explain).textContent, 'The compose configuration changed since the previous crash report (config hash differs).');
});

test('CrashDetailView falls back to a generic heading and omits empty parts of the explanation', async () => {
  await setup({ routes: { 'GET /api/crashes/:id': { body: report({ explanation: undefined, changed_since_last_run: false }) } } });
  assert.equal($('#cr-explain-h').textContent, 'What happened');
  assert.equal($('.cr-steps'), null);
  assert.equal($('.cr-explain .cr-warn'), null);
});

test('CrashDetailView lists the facts with readable ids, memory against the limit and CPU', async () => {
  await setup();
  const facts = Object.fromEntries($$('.cr-facts > div').map((d) => [d.querySelector('dt').textContent, d.querySelector('dd').textContent.replace(/\s+/g, ' ').trim()]));
  assert.equal(facts.Reason, 'Out of memory');
  assert.equal(facts.Exit, 'Exit 137 (SIGKILL)');
  assert.equal(facts['Ran for'], '2m 05s');
  assert.equal(facts['Restart count'], '4');
  assert.equal(facts['Memory at death'], '400 MiB of 512 MiB (78%)');
  assert.equal(facts['CPU at death'], '91.2%');
  assert.equal(facts['Image id'], '1234567890ab');
  assert.equal(facts['Container id'], 'abcdef012345');
  assert.equal(facts['Config hash'], 'cfgcfgcfgcfg');
  assert.equal(facts['Docker error'], 'cannot allocate memory');
});

test('CrashDetailView leaves out facts that were not recorded', async () => {
  await setup({ routes: { 'GET /api/crashes/:id': { body: report({ image_id: '', container_id: '', config_hash: '', docker_error: '', last_cpu: 0, last_memory: 0, memory_limit: 0 }) } } });
  const labels = $$('.cr-facts dt').map((d) => d.textContent);
  assert.deepEqual(labels, ['Reason', 'Exit', 'Ran for', 'Restart count', 'Memory at death', 'CPU at death']);
  const cpu = $$('.cr-facts > div').find((d) => d.querySelector('dt').textContent === 'CPU at death');
  assert.equal(cpu.querySelector('dd').textContent, '—');
});

test('CrashDetailView tells the story: started, ran for, died, report captured', async () => {
  await setup();
  const steps = $$('.cr-timeline li').map((li) => li.querySelector('strong').textContent);
  assert.deepEqual(steps, ['Started', 'Ran for', 'Died', 'Report captured']);
  assert.match(text($$('.cr-timeline li')[1]), /2m 05s/);
});

test('CrashDetailView draws CPU and memory charts with text alternatives, or says there are no samples', async () => {
  await setup();
  const charts = $$('.cr-chart');
  assert.equal(charts.length, 2);
  assert.match(charts[0].querySelector('svg').getAttribute('aria-label'), /^CPU over the last minutes: from 10\.0 to 91\.0 percent, last 91\.0 percent$/);
  assert.match(charts[1].querySelector('svg').getAttribute('aria-label'), /^Memory over the last minutes: from 100 MiB to 400 MiB, limit 512 MiB$/);
  assert.ok(charts[0].querySelector('polyline').getAttribute('points').length > 0);
  assert.ok(charts[1].querySelector('line.cr-limit'), 'the memory limit is drawn');
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ routes: { 'GET /api/crashes/:id': { body: report({ samples: [] }) } } });
  assert.equal($('.cr-chart'), null);
  assert.match(text(), /No resource samples were available for this container\./);
});

test('CrashDetailView lists the actions taken in the half hour before, or says there were none', async () => {
  await setup();
  const item = $('#cr-changes-h').parentElement.querySelector('li');
  assert.equal(item.querySelector('.badge').textContent, 'Operation');
  assert.equal(item.querySelector('strong').textContent, 'container.restart');
  assert.match(text(item), /succeededby alice5m beforerestarted web/);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ routes: { 'GET /api/crashes/:id': { body: report({ recent_changes: [] }) } } });
  assert.match(text($('#cr-changes-h').parentElement), /LightHouse recorded no actions on this container or its stack in that time\./);
});

test('CrashDetailView shows the health check only when the container had one', async () => {
  await setup();
  const health = $('#cr-health-h').parentElement;
  assert.equal(text(health.querySelector('.cr-sub')), 'unhealthy, 3 failed checks in a row');
  const entries = $$('li', health);
  assert.equal(entries[0].querySelector('.badge-error').textContent, 'exit 1');
  assert.equal(entries[0].querySelector('pre').textContent, 'curl: refused');
  assert.equal(entries[1].querySelector('.badge-success').textContent, 'exit 0');
  assert.equal(entries[1].querySelector('pre').textContent, '(no output)');
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ routes: { 'GET /api/crashes/:id': { body: report({ health: null }) } } });
  assert.equal($('#cr-health-h'), null);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ routes: { 'GET /api/crashes/:id': { body: report({ health: { status: 'starting', log: [] } }) } } });
  assert.match(text($('#cr-health-h').parentElement), /No health check runs were recorded\./);
});

test('CrashDetailView shows the captured logs with a line count and why they may be incomplete', async () => {
  await setup();
  assert.equal($('pre.cr-logs').textContent, 'line one\nline two\nline three\n');
  assert.equal($('pre.cr-logs').getAttribute('aria-label'), 'Captured container logs');
  assert.match(text($('#cr-logs-h').parentElement.parentElement), /3 lines, secrets redacted/);
  assert.equal($('[role="note"].cr-warn:not(.cr-explain *)', $('#cr-logs-h').closest('section')).textContent, 'Only the newest part of the logs is shown.');
  assert.equal(button('Copy').disabled, false);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ routes: { 'GET /api/crashes/:id': { body: report({ logs: '', logs_unavailable: true, env_keys: [] }) } } });
  assert.equal($('pre.cr-logs'), null);
  assert.match(text(), /No log output was captured\./);
  assert.match(text(), /Logs could not be captured\./);
  assert.equal(button('Copy').disabled, true);
  assert.match(text(), /No environment was recorded\./);
});

test('CrashDetailView lists the environment variable names only', async () => {
  await setup();
  assert.deepEqual($$('.cr-env li').map((li) => li.textContent), ['PATH', 'DB_HOST']);
  assert.match(text(), /Only the names are stored; values are never kept\./);
});

// ─── errors ──────────────────────────────────────────────────────────────────

test('CrashDetailView says a report is gone for 404 and 400 answers', async () => {
  for (const status of [404, 400]) {
    await setup({ routes: { 'GET /api/crashes/:id': { status, body: { error: 'not found' } } } });
    assert.equal($('[role="alert"] h3').textContent, 'Crash report not found');
    assert.equal($('[role="alert"] a').getAttribute('href'), '/crashes');
    assert.equal(button('Try again'), undefined);
    assert.equal($('h1'), null);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('CrashDetailView shows other failures with a retry (401, 403, 500, network)', async () => {
  for (const [route, message] of [
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ status: 500, body: {} }, 'Request failed (HTTP 500)'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ routes: { 'GET /api/crashes/:id': route } });
    assert.equal($('[role="alert"] h3').textContent, 'Could not load the crash report');
    assert.equal($('[role="alert"] p').textContent, message);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  let attempt = 0;
  await setup({ routes: { 'GET /api/crashes/:id': () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: report() }) } });
  button('Try again').click();
  await settle();
  assert.equal($('[role="alert"]'), null);
  assert.equal($('h1').textContent.includes('web'), true);
});

// ─── shortcuts and permissions ───────────────────────────────────────────────

test('CrashDetailView offers Open container for the local container that carries the name', async () => {
  await setup();
  const link = $$('.cr-actions a').find((a) => a.textContent === 'Open container');
  assert.equal(link.getAttribute('href'), '/containers/c-web-new', 'a remote container of the same name is never offered');
  assert.equal(calls('GET', '/api/containers').length, 1);
});

test('CrashDetailView offers no shortcuts when the container no longer exists or the list cannot be read', async () => {
  for (const route of [{ body: [] }, { status: 403, body: { error: 'no' } }, { networkError: true }, { body: [{ id: 'r', name: 'web', is_remote: true }] }]) {
    await setup({ user: admin, routes: { 'GET /api/containers': route } });
    assert.equal($$('.cr-actions a').length, 0);
    assert.equal(restartButton(), undefined);
    assert.ok($('h1'), 'the report itself is still shown');
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('CrashDetailView shows Restart only to people who may restart, and Delete only to administrators', async () => {
  await setup({ user: { id: 2, is_admin: false } });
  assert.equal(restartButton(), undefined);
  assert.equal(button('Delete report'), undefined);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ user: { id: 2, is_admin: false, can_restart: true }, perm: false });
  assert.equal(restartButton(), undefined, 'the environment switches restarting off');
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ user: { id: 2, is_admin: false, can_restart: true }, perm: true });
  assert.ok(restartButton());
  assert.equal(button('Delete report'), undefined);
  wrapper.unmount();
  api.restore();
  mock.timers.reset();

  await setup({ user: admin });
  assert.ok(restartButton());
  assert.ok(button('Delete report'));
});

// ─── restart ─────────────────────────────────────────────────────────────────

test('CrashDetailView checks a restart with a dry run first and shows the plan and findings', async () => {
  await setup({ user: admin });
  restartButton().click();
  await settle();
  const posts = calls('POST', '/api/operations/container.restart/run');
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].json, { params: { container: 'c-web-new' }, dry_run: true });
  const panel = section('Restart confirmation');
  assert.equal(panel.querySelector('h2').textContent, 'Restart web?');
  assert.equal(panel.querySelector('.cr-plan').textContent, 'Would restart web');
  assert.match(text(panel.querySelector('.cr-findings')), /warn Has 3 dependants/);
  assert.equal(button('Confirm restart').disabled, false);
});

test('CrashDetailView shows a checking state, and keeps Restart and Confirm disabled while busy', async () => {
  const gate = deferred();
  await setup({ user: admin, routes: { 'POST /api/operations/container.restart/run': async () => { await gate.promise; return { body: { run: { status: 'dry_run' }, plan: 'ok' } }; } } });
  restartButton().click();
  await settle();
  assert.equal($('[role="status"]', section('Restart confirmation')).textContent, 'Checking what would happen…');
  assert.equal(restartButton().disabled, true);
  assert.equal(button('Working…').disabled, true);
  assert.equal(button('Cancel', section('Restart confirmation')).disabled, true);
  restartButton().click();
  gate.resolve();
  await settle();
  assert.equal(calls('POST', '/api/operations/container.restart/run').length, 1);
  assert.equal(button('Confirm restart').disabled, false);
});

test('CrashDetailView cancelling the restart sends no restart request', async () => {
  await setup({ user: admin });
  restartButton().click();
  await settle();
  button('Cancel', section('Restart confirmation')).click();
  await settle();
  assert.equal(section('Restart confirmation'), null);
  assert.equal(calls('POST', '/api/operations/container.restart/run').filter((c) => !c.json.dry_run).length, 0);
});

test('CrashDetailView confirms the restart for real, toasts and refreshes the container list', async () => {
  await setup({ user: admin });
  restartButton().click();
  await settle();
  button('Confirm restart').click();
  await settle();
  const posts = calls('POST', '/api/operations/container.restart/run');
  assert.equal(posts.length, 2);
  assert.deepEqual(posts[1].json, { params: { container: 'c-web-new' }, dry_run: false });
  assert.equal(sharedState.toast.title, 'Restarted');
  assert.equal(sharedState.toast.message, 'Restarted web');
  assert.equal(section('Restart confirmation'), null);
  assert.equal(calls('GET', '/api/containers').length, 2);
});

test('CrashDetailView blocks a double confirm', async () => {
  const gate = deferred();
  await setup({
    user: admin,
    routes: {
      'POST /api/operations/container.restart/run': async (req) => {
        if (req.json.dry_run) return { body: { run: { status: 'dry_run' }, plan: 'ok' } };
        await gate.promise;
        return { body: { run: { status: 'succeeded' }, result: {} } };
      },
    },
  });
  restartButton().click();
  await settle();
  const confirm = button('Confirm restart');
  confirm.click();
  confirm.click();
  await settle();
  assert.equal(button('Working…').disabled, true);
  gate.resolve();
  await settle();
  assert.equal(calls('POST', '/api/operations/container.restart/run').filter((c) => !c.json.dry_run).length, 1);
  assert.equal(sharedState.toast.message, 'The container was restarted.');
});

test('CrashDetailView refuses to confirm when the dry run says the restart cannot run', async () => {
  await setup({
    user: admin,
    routes: { 'POST /api/operations/container.restart/run': { status: 403, body: { run: { status: 'denied', message: 'You may not restart this container' }, findings: [{ severity: 'block', message: 'policy' }] } } },
  });
  restartButton().click();
  await settle();
  const panel = section('Restart confirmation');
  assert.equal(panel.querySelector('[role="alert"]').textContent, 'You may not restart this container');
  assert.equal(button('Confirm restart').disabled, true);
  assert.match(text(panel.querySelector('.cr-findings')), /block policy/);
});

test('CrashDetailView shows why a restart could not be checked or performed (403, 500, network)', async () => {
  for (const [route, message] of [
    [{ status: 403, body: { error: 'Restarting is disabled' } }, 'Restarting is disabled'],
    [{ status: 500, body: {} }, 'Request failed (HTTP 500)'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ user: admin, routes: { 'POST /api/operations/container.restart/run': route } });
    restartButton().click();
    await settle();
    assert.equal(section('Restart confirmation').querySelector('[role="alert"]').textContent, message);
    assert.equal(button('Confirm restart').disabled, true);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }

  await setup({
    user: admin,
    routes: {
      'POST /api/operations/container.restart/run': (req) => (req.json.dry_run
        ? { body: { run: { status: 'dry_run' }, plan: 'ok' } }
        : { status: 500, body: { run: { status: 'failed', message: 'docker refused' } } }),
    },
  });
  restartButton().click();
  await settle();
  button('Confirm restart').click();
  await settle();
  assert.equal(section('Restart confirmation').querySelector('[role="alert"]').textContent, 'docker refused');
  assert.equal(sharedState.toast.visible, false);
  assert.equal(button('Confirm restart').disabled, true, 'a failed attempt must be re-checked, not repeated blindly');
});

// ─── delete ──────────────────────────────────────────────────────────────────

test('CrashDetailView asks before deleting and Cancel sends nothing', async () => {
  await setup({ user: admin });
  button('Delete report').click();
  await settle();
  const panel = section('Delete confirmation');
  assert.equal(panel.querySelector('h2').textContent, 'Delete this report?');
  assert.match(text(panel), /removed for everyone\. This cannot be undone\./);
  button('Cancel', panel).click();
  await settle();
  assert.equal(section('Delete confirmation'), null);
  assert.equal(calls('DELETE', '/api/crashes/9').length, 0);

  button('Delete report').click();
  await settle();
  button('Delete report').click();
  await settle();
  assert.equal(section('Delete confirmation'), null, 'the header button toggles the panel');
});

test('CrashDetailView deletes the report, toasts and returns to the list', async () => {
  await setup({ user: admin });
  button('Delete report').click();
  await settle();
  button('Delete report', section('Delete confirmation')).click();
  await settle();
  assert.equal(calls('DELETE', '/api/crashes/9').length, 1);
  assert.equal(sharedState.toast.title, 'Deleted');
  assert.equal(router.currentRoute.value.fullPath, '/crashes');
});

test('CrashDetailView shows why a delete failed and does not leave the page (403, 404, network)', async () => {
  for (const [route, message] of [
    [{ status: 403, body: { error: 'Administrators only' } }, 'Administrators only'],
    [{ status: 404, body: { error: 'already deleted' } }, 'already deleted'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ user: admin, routes: { 'DELETE /api/crashes/:id': route } });
    button('Delete report').click();
    await settle();
    button('Delete report', section('Delete confirmation')).click();
    await settle();
    assert.equal(section('Delete confirmation').querySelector('[role="alert"]').textContent, message);
    assert.equal(router.currentRoute.value.fullPath, '/crashes/9');
    assert.equal(sharedState.toast.visible, false);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
});

test('CrashDetailView blocks a double delete', async () => {
  const gate = deferred();
  await setup({ user: admin, routes: { 'DELETE /api/crashes/:id': async () => { await gate.promise; return { status: 204 }; } } });
  button('Delete report').click();
  await settle();
  const confirm = button('Delete report', section('Delete confirmation'));
  confirm.click();
  await settle();
  const working = button('Deleting…');
  assert.equal(working.disabled, true);
  assert.equal(button('Cancel', section('Delete confirmation')).disabled, true);
  working.click();
  gate.resolve();
  await settle();
  assert.equal(calls('DELETE', '/api/crashes/9').length, 1);
});

// ─── logs ────────────────────────────────────────────────────────────────────

test('CrashDetailView copies the logs to the clipboard', async () => {
  const written = [];
  const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (value) => { written.push(value); } } });
  try {
    await setup();
    button('Copy').click();
    await settle();
    assert.deepEqual(written, ['line one\nline two\nline three\n']);
    assert.equal(sharedState.toast.title, 'Copied');
    assert.equal(sharedState.toast.type, 'success');
  } finally {
    if (original) Object.defineProperty(navigator, 'clipboard', original);
    else delete navigator.clipboard;
  }
});

test('CrashDetailView selects the logs for a manual copy when the clipboard is unavailable', async () => {
  const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied'); } } });
  try {
    await setup();
    button('Copy').click();
    await settle();
    assert.equal(sharedState.toast.title, 'Press Ctrl+C');
    assert.equal(sharedState.toast.type, 'info');
    assert.match(window.getSelection().toString(), /line one/);
  } finally {
    window.getSelection().removeAllRanges();
    if (original) Object.defineProperty(navigator, 'clipboard', original);
    else delete navigator.clipboard;
  }
});

// ─── route changes ───────────────────────────────────────────────────────────

test('CrashDetailView loads another report when the route changes and closes open panels', async () => {
  await setup({ user: admin, routes: { 'GET /api/crashes/:id': (req) => ({ body: report({ id: Number(req.path.split('/').pop()), container_name: `web-${req.path.split('/').pop()}` }) }) } });
  button('Delete report').click();
  await settle();
  assert.ok(section('Delete confirmation'));
  await router.push('/crashes/10');
  await settle();
  assert.equal($('h1').textContent.includes('web-10'), true);
  assert.equal(section('Delete confirmation'), null);
  assert.equal(calls('GET', '/api/crashes/10').length, 1);
});

test('CrashDetailView ignores a slow answer for a report that is no longer shown', async () => {
  const slow = deferred();
  await setup({
    routes: {
      'GET /api/crashes/:id': async (req) => {
        if (req.path.endsWith('/9')) {
          await slow.promise;
          return { body: report({ id: 9, container_name: 'old-one' }) };
        }
        return { body: report({ id: 10, container_name: 'new-one' }) };
      },
    },
  });
  assert.ok($('[role="status"]'));
  await router.push('/crashes/10');
  await settle();
  assert.equal($('h1').textContent.includes('new-one'), true);
  slow.resolve();
  await settle();
  assert.equal($('h1').textContent.includes('new-one'), true, 'the late answer for report 9 was dropped');
  assert.equal(text().includes('old-one'), false);
});
