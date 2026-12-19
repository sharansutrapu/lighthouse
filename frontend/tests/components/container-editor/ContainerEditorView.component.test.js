import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory, RouterView } from 'vue-router';
import ContainerEditorView from '../../../src/features/container-editor/ContainerEditorView.vue';
import ConfirmDialog from '../../../src/components/ui/ConfirmDialog.vue';
import { resolveConfirm } from '../../../src/components/ui/useConfirm.js';
import { sharedState } from '../../../src/utils/sharedState.js';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, byLabel, richSpec, setValue, signIn, signOut, text } from './_helpers.js';

const Blank = { render: () => h('div', { id: 'blank' }) };
const Root = { render: () => [h(RouterView), h(ConfirmDialog)] };

let api;
let wrapper;
let router;

// Timers are mocked so the 450 ms plan debounce is stepped by hand; promises and
// the mocked fetch settle through setImmediate, which stays real.
const settle = async (rounds = 10) => {
  for (let i = 0; i < rounds; i += 1) await new Promise((resolve) => setImmediate(resolve));
};
const tick = async (ms) => {
  mock.timers.tick(ms);
  await settle();
};
const deferred = () => {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
};

const specReply = (over = {}) => ({
  spec: richSpec(),
  name: 'web',
  image: 'registry.example.com/team/web:1.4.2',
  state: 'running',
  editable: true,
  can_edit_dangerous: true,
  can_force: false,
  anonymous_volumes: [],
  findings: [],
  ...over,
});
const planReply = (over = {}) => ({
  changes: [{ path: 'image', section: 'basics', kind: 'changed', risk: 'low', old: 'a', new: 'b' }],
  findings: [],
  in_place_ok: false,
  recreate_required: true,
  ...over,
});
const applyOk = { body: { status: 'applied', result: { message: 'Container updated', data: { id: 'newcontainer0123456789' } } } };

async function setup({ routes = {}, path = '/containers/c1/edit' } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  api = mockApi({
    'GET /api/containers/:id/spec': { body: specReply() },
    'POST /api/containers/:id/spec/plan': { body: planReply() },
    'POST /api/containers/:id/spec/apply': applyOk,
    'GET /api/containers/:id/spec/history': { body: [] },
    'GET /api/containers/:id/compose': { body: { yaml: 'services: {}', service: 'web' } },
    'GET /api/networks': { body: [] },
    'GET /api/containers': { body: [] },
    ...routes,
  });
  router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/containers', component: Blank },
      { path: '/containers/:id', component: Blank },
      { path: '/containers/:id/edit', component: ContainerEditorView },
    ],
  });
  router.push(path);
  await router.isReady();
  wrapper = mount(Root, { attachTo: document.body, global: { plugins: [router] } });
  await settle();
}

test.afterEach(() => {
  resolveConfirm(false);
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

const plans = () => api.callsTo('POST', '/api/containers/c1/spec/plan');
const applies = () => api.callsTo('POST', '/api/containers/c1/spec/apply');
const specLoads = (id = 'c1') => api.callsTo('GET', `/api/containers/${id}/spec`);
const editImage = async (value = 'nginx:1.27') => {
  setValue(byLabel('Image'), value);
  await settle(2);
};
const panelApply = () => $('.ce-changes-foot .ce-btn-primary');
const panelDiscard = () => $('.ce-changes-foot .ce-btn-secondary');
const panelText = () => text($('.ce-changes'));
const headerButton = (label) => $$('.ce-header-actions button').find((b) => b.textContent.trim() === label);
const dialogTitle = () => $('[role="dialog"] h2')?.textContent;

// A change that has been planned and is ready to apply.
async function planned() {
  await editImage();
  await tick(450);
}

// ─── loading and errors ──────────────────────────────────────────────────────

test('shows a loading state until the container spec arrives, then the form', async () => {
  const gate = deferred();
  await setup({ routes: { 'GET /api/containers/:id/spec': async () => { await gate.promise; return { body: specReply() }; } } });
  assert.ok($('[aria-label="Loading the container"]'));
  assert.equal($('.ce-form'), null);
  assert.equal(headerButton('History').disabled, true, 'dialogs cannot be opened before the container is loaded');

  gate.resolve();
  await settle();
  assert.equal($('[aria-label="Loading the container"]'), null);
  assert.equal($('h1').textContent, 'Edit web');
  assert.match($('.ce-title-sub').textContent, /running/);
  assert.match($('.ce-title-sub code').textContent, /registry\.example\.com\/team\/web:1\.4\.2/);
  assert.equal(byLabel('Image').value, 'registry.example.com/team/web:1.4.2');
  assert.deepEqual($$('.ce-nav-item').map((b) => b.textContent.trim()), ['Basics', 'Environment', 'Ports', 'Mounts', 'Networks', 'Labels', 'Health', 'Resources', 'Logging', 'Security']);
  assert.equal(specLoads().length, 1);
  assert.equal(specLoads()[0].headers.authorization.startsWith('Bearer '), true);
  assert.equal($('a.ce-muted').getAttribute('href'), '/containers/c1');
  assert.equal(plans().length, 0, 'nothing is planned for an untouched form');
});

test('shows the Compose project the container belongs to', async () => {
  await setup({ routes: { 'GET /api/containers/:id/spec': { body: specReply({ compose_project: 'shop' }) } } });
  assert.equal($('.ce-title-sub .badge-warning').textContent, 'Compose project: shop');
});

test('explains load failures and only offers a retry when trying again can help', async () => {
  const cases = [
    [404, 'Container not found', false],
    [403, 'You cannot edit this container', false],
    [501, 'Remote containers cannot be edited yet', false],
    [500, 'The container could not be loaded', true],
    [401, 'The container could not be loaded', true],
  ];
  for (const [status, title, retry] of cases) {
    await setup({ routes: { 'GET /api/containers/:id/spec': { status, body: { error: `server says ${status}` } } } });
    const card = $('[role="alert"]');
    assert.equal(card.querySelector('h2').textContent, title, String(status));
    assert.match(card.textContent, new RegExp(`server says ${status}`));
    assert.equal(button('Try again') !== undefined, retry, `retry for ${status}`);
    assert.equal(card.querySelector('a').getAttribute('href'), '/containers');
    assert.equal($('.ce-form'), null);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  wrapper = null;
});

test('shows an unreachable-server message and recovers when Try again succeeds', async () => {
  let attempt = 0;
  await setup({ routes: { 'GET /api/containers/:id/spec': () => (++attempt === 1 ? { networkError: true } : { body: specReply() }) } });
  assert.match($('[role="alert"]').textContent, /The server is unreachable\./);
  button('Try again').click();
  await settle();
  assert.equal($('[role="alert"]'), null);
  assert.equal(byLabel('Image').value, 'registry.example.com/team/web:1.4.2');
  assert.equal(specLoads().length, 2);
});

// ─── read-only and permissions ───────────────────────────────────────────────

test('shows the platform container read-only and disables editing actions', async () => {
  await setup({ routes: { 'GET /api/containers/:id/spec': { body: specReply({ editable: false, platform: true, findings: [{ code: 'platform', severity: 'block', message: 'platform note' }] }) } } });
  assert.match($('.ce-banner-info[role="note"]').textContent, /The LightHouse platform container/);
  assert.equal($('fieldset.ce-form').disabled, true);
  assert.equal(headerButton('Import docker run').disabled, true);
  assert.equal(headerButton('Duplicate…').disabled, true);
  assert.equal(headerButton('Rename…').disabled, true);
  assert.equal(headerButton('Export compose').disabled, false);
  assert.equal(headerButton('History').disabled, false);
  assert.match(panelText(), /This container cannot be edited here\./);
  assert.equal(panelApply().disabled, true);
  assert.doesNotMatch(text(), /platform note/, 'the platform finding is not repeated as a note');
});

test('shows what the server knows about blockers up front, rewording the anonymous volume note', async () => {
  await setup({
    routes: {
      'GET /api/containers/:id/spec': {
        body: specReply({
          anonymous_volumes: [{ target: '/var/lib/db' }],
          findings: [{ code: 'anonymous_volumes', severity: 'block', message: 'raw' }, { code: 'host_port', severity: 'warn', message: 'Port 8080 is shared' }],
        }),
      },
    },
  });
  const notes = $$('.ce-banner[role="note"]');
  assert.equal(notes.length, 2);
  assert.match(notes[0].textContent, /anonymous volumes \(\/var\/lib\/db\)/);
  assert.ok(notes[0].classList.contains('ce-banner-warn'));
  assert.equal(notes[1].textContent.trim(), 'Port 8080 is shared');
  assert.ok(notes[1].classList.contains('ce-banner-info'));
});

test('a non-administrator cannot introduce a dangerous setting: it is explained and nothing is planned', async () => {
  await setup({ routes: { 'GET /api/containers/:id/spec': { body: specReply({ can_edit_dangerous: false }) } } });
  setValue(byLabel('Type', $('[role="group"][aria-label="Mount 1"]')), 'bind');
  await settle(2);
  const mount1 = $('[role="group"][aria-label="Mount 1"]');
  setValue(byLabel('Host path', mount1), '/var/run/docker.sock');
  await settle(2);
  await tick(1000);
  assert.match(panelText(), /Only an administrator can make these changes/);
  assert.match(panelText(), /mounting \/var\/run\/docker\.sock is dangerous/i);
  assert.equal(plans().length, 0, 'the server is not asked about a change that cannot be allowed');
  assert.equal(panelApply().disabled, true);
});

// ─── live plan ───────────────────────────────────────────────────────────────

test('plans an edit after a short pause with the exact spec and options', async () => {
  await setup();
  await editImage('nginx:1.27');
  assert.equal(plans().length, 0, 'not before the debounce elapses');
  assert.match(panelText(), /Checking the changes…/);
  assert.equal(panelApply().disabled, true);

  await tick(449);
  assert.equal(plans().length, 0);
  await tick(1);
  assert.equal(plans().length, 1);
  assert.equal(plans()[0].path, '/api/containers/c1/spec/plan');
  assert.deepEqual(plans()[0].json, { spec: { ...richSpec(), image: 'nginx:1.27' }, health_timeout: 60 });

  assert.match(panelText(), /1 change/);
  assert.match(panelText(), /The container will be recreated/);
  assert.equal(panelApply().textContent.trim(), 'Review and recreate');
  assert.equal(panelApply().disabled, false);
  assert.equal($('.ce-nav-item .ce-nav-count').getAttribute('aria-label'), '1 changes');
});

test('typing quickly sends a single plan request for the final value', async () => {
  await setup();
  for (const value of ['n', 'ng', 'ngi', 'nginx']) {
    await editImage(value);
    await tick(200);
  }
  assert.equal(plans().length, 0);
  await tick(250);
  assert.equal(plans().length, 1);
  assert.equal(plans()[0].json.spec.image, 'nginx');
});

test('an older plan answer that arrives late never replaces the newer one', async () => {
  const gates = [deferred(), deferred()];
  let call = 0;
  await setup({
    routes: {
      'POST /api/containers/:id/spec/plan': async (req) => {
        const mine = call++;
        await gates[mine].promise;
        return { body: planReply({ changes: [{ path: 'image', section: 'basics', kind: 'changed', risk: 'low', old: 'a', new: req.json.spec.image }] }) };
      },
    },
  });
  await editImage('first:1');
  await tick(450);
  await editImage('second:2');
  await tick(450);
  assert.equal(plans().length, 2);

  gates[1].resolve();
  await settle();
  assert.match($('.ce-change-values ins').textContent, /second:2/);
  gates[0].resolve();
  await settle();
  assert.match($('.ce-change-values ins').textContent, /second:2/, 'the answer for the superseded edit was dropped');
  assert.equal($('.ce-changes-stale'), null);
  assert.equal(panelApply().disabled, false);
});

test('keeps Apply disabled while the plan is for an older form', async () => {
  await setup();
  await planned();
  assert.equal(panelApply().disabled, false);
  await editImage('nginx:1.28');
  assert.ok($('.ce-changes-stale'), 'the previous plan is dimmed');
  assert.equal(panelApply().disabled, true);
  panelApply().click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
  await tick(450);
  assert.equal(panelApply().disabled, false);
});

test('form problems are listed and stop planning', async () => {
  await setup();
  setValue(byLabel('Image'), '');
  await settle(2);
  await tick(1000);
  assert.match(panelText(), /Fix 1 problem to see the changes/);
  assert.match(panelText(), /An image is required\./);
  assert.equal(plans().length, 0);
  assert.equal(panelApply().disabled, true);
  assert.equal(byLabel('Image').getAttribute('aria-invalid'), 'true');

  await editImage('nginx');
  await tick(450);
  assert.equal(plans().length, 1);
  assert.doesNotMatch(panelText(), /Fix 1 problem/);
});

test('shows plan errors from the server (400, 403, 404, 501, 401 and network) and does not allow applying', async () => {
  const cases = [
    [{ status: 400, body: { error: 'port 80 is invalid', field: 'ports' } }, 'The server rejected a value', /port 80 is invalid/],
    [{ status: 403, body: { error: 'Only administrators can add privileged', dangerous: ['privileged'] } }, 'Only an administrator can make these changes', /Only administrators can add privileged/],
    [{ status: 403, body: { error: 'You may not edit this container' } }, 'Not permitted', /You may not edit this container/],
    [{ status: 404, body: { error: 'container vanished' } }, 'Container not found', /container vanished/],
    [{ status: 501, body: { error: 'remote' } }, 'Remote containers cannot be edited yet', /remote/],
    [{ status: 401, body: { error: 'Authentication required' } }, 'The changes could not be checked', /Authentication required/],
    [{ networkError: true }, 'The changes could not be checked', /The server is unreachable\./],
  ];
  for (const [route, title, message] of cases) {
    await setup({ routes: { 'POST /api/containers/:id/spec/plan': route } });
    await planned();
    const banner = $('.ce-changes .ce-banner-error');
    assert.equal(banner.querySelector('strong').textContent, title);
    assert.match(banner.textContent, message);
    assert.equal(panelApply().disabled, true);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  wrapper = null;
});

test('plans again when a recreate option changes (anonymous volumes) and sends the choice', async () => {
  await setup({
    routes: {
      'GET /api/containers/:id/spec': { body: specReply({ anonymous_volumes: [{ target: '/cache' }] }) },
      'POST /api/containers/:id/spec/plan': { body: planReply({ findings: [{ code: 'anonymous_volumes', severity: 'block', overridable: false, message: 'data would be lost' }] }) },
    },
  });
  await planned();
  assert.equal(panelApply().disabled, true, 'blocked until the user accepts the loss');
  setValue($('.ce-changes .ce-check input'), true);
  await settle(2);
  await tick(450);
  assert.equal(plans().length, 2);
  assert.equal(plans()[1].json.accept_anonymous_volume_loss, true);
});

test('an administrator can force a blocked plan and the override is sent with the apply request', async () => {
  const blocked = planReply({ findings: [{ code: 'image', severity: 'block', overridable: true, message: 'image not pulled' }] });
  await setup({
    routes: {
      'GET /api/containers/:id/spec': { body: specReply({ can_force: true }) },
      'POST /api/containers/:id/spec/plan': { body: blocked },
    },
  });
  await planned();
  assert.equal(panelApply().disabled, true);
  assert.match(panelText(), /Administrator override/);
  setValue($$('.ce-changes .ce-check input').find((i) => i.closest('label').textContent.includes('Administrator override')), true);
  await settle(2);
  assert.equal(panelApply().disabled, false);
  panelApply().click();
  await settle();
  button('Recreate container').click();
  await settle();
  assert.equal(applies()[0].json.force, true);
});

// ─── apply ───────────────────────────────────────────────────────────────────

test('applying sends the edited spec after confirmation and offers to open the container', async () => {
  await setup();
  await planned();
  panelApply().click();
  await settle();
  assert.equal(dialogTitle(), 'Apply changes to web?');
  assert.equal(applies().length, 0, 'nothing is sent until confirmed');

  button('Recreate container').click();
  await settle();
  assert.equal(applies().length, 1);
  assert.equal(applies()[0].path, '/api/containers/c1/spec/apply');
  assert.deepEqual(applies()[0].json, { spec: { ...richSpec(), image: 'nginx:1.27' }, health_timeout: 60 });
  assert.match(text($('[role="dialog"]')), /Container updated/);

  button('Open container').click();
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers/newcontainer0123456789');
  assert.equal($('[role="dialog"]'), null);
  assert.equal(api.callsTo('GET', '/api/containers').length, 1, 'the container list is refreshed');
});

test('cancelling the apply dialog sends nothing and keeps the edits', async () => {
  await setup();
  await planned();
  panelApply().click();
  await settle();
  button('Cancel').click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
  assert.equal(applies().length, 0);
  assert.equal(byLabel('Image').value, 'nginx:1.27');
  assert.equal(plans().length, 1, 'no extra plan request');
});

test('after a successful apply that gives the container a new id, the editor follows it', async () => {
  await setup();
  await planned();
  panelApply().click();
  await settle();
  button('Recreate container').click();
  await settle();
  button('Keep editing').click();
  await settle();

  assert.equal(router.currentRoute.value.fullPath, '/containers/newcontainer0123456789/edit');
  assert.equal(specLoads('newcontainer0123456789').length, 1, 'the new container is loaded');
  assert.equal($('[role="dialog"]'), null, 'no unsaved-changes prompt for a completed apply');
  assert.equal(api.callsTo('GET', '/api/containers').length, 1);
});

test('after an in-place apply the editor toasts and reloads the same container in the background', async () => {
  let loads = 0;
  await setup({
    routes: {
      'GET /api/containers/:id/spec': () => ({ body: specReply({ spec: { ...richSpec(), image: ++loads === 1 ? richSpec().image : 'nginx:1.27' } }) }),
      'POST /api/containers/:id/spec/apply': { body: { status: 'applied', result: { message: 'Limits updated', data: { mode: 'in_place' } } } },
    },
  });
  await planned();
  panelApply().click();
  await settle();
  button('Recreate container').click();
  await settle();
  button('Keep editing').click();
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers/c1/edit');
  assert.equal(sharedState.toast.visible, true);
  assert.equal(sharedState.toast.title, 'Updated');
  assert.equal(sharedState.toast.message, 'Limits updated');
  assert.equal(specLoads().length, 2);
  assert.equal(byLabel('Image').value, 'nginx:1.27');
  assert.match(panelText(), /Nothing has changed yet/, 'the applied edit is now the baseline');
  assert.equal($('[role="dialog"]'), null);
});

test('a failed apply keeps the form and checks it again', async () => {
  await setup({
    routes: {
      'POST /api/containers/:id/spec/apply': { status: 500, body: { status: 'rolled_back', error: 'unhealthy', result: { data: { reason: 'did not become healthy' } } } },
    },
  });
  await planned();
  panelApply().click();
  await settle();
  button('Recreate container').click();
  await settle();
  assert.match(text($('[role="dialog"]')), /did not become healthy/);
  button('Back to the editor').click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
  assert.equal(byLabel('Image').value, 'nginx:1.27');
  assert.equal(sharedState.toast.visible, false);
  await tick(450);
  assert.equal(plans().length, 2, 're-planned against the container as it is now');
  assert.equal(api.callsTo('GET', '/api/containers').length, 0);
});

test('apply errors for 403 and network failures are shown in the dialog', async () => {
  for (const route of [{ status: 403, body: { status: 'denied', error: 'Administrators only' } }, { networkError: true }]) {
    await setup({ routes: { 'POST /api/containers/:id/spec/apply': route } });
    await planned();
    panelApply().click();
    await settle();
    button('Recreate container').click();
    await settle();
    assert.match(text($('[role="dialog"]')), route.networkError ? /The server is unreachable\./ : /Administrators only/);
    assert.equal(button('Open container'), undefined);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }
  wrapper = null;
});

// ─── discard / leave ─────────────────────────────────────────────────────────

test('Discard changes restores the loaded values and stops planning', async () => {
  await setup();
  await planned();
  panelDiscard().click();
  await settle();
  assert.equal(byLabel('Image').value, 'registry.example.com/team/web:1.4.2');
  assert.match(panelText(), /Nothing has changed yet/);
  assert.equal(panelDiscard().disabled, true);
  assert.equal(panelApply().disabled, true);
  await tick(1000);
  assert.equal(plans().length, 1);
});

test('leaving with unapplied edits asks first: Keep editing stays, Leave goes', async () => {
  await setup();
  await editImage();
  const navigation = router.push('/containers');
  await settle();
  const dialog = $$('[role="dialog"]').find((d) => d.textContent.includes('Leave without applying?'));
  assert.ok(dialog);
  assert.match(dialog.textContent, /changes that are not applied/);

  button('Keep editing', dialog).click();
  await navigation;
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers/c1/edit');
  assert.equal(byLabel('Image').value, 'nginx:1.27');

  const second = router.push('/containers');
  await settle();
  button('Leave', $$('[role="dialog"]').find((d) => d.textContent.includes('Leave without applying?'))).click();
  await second;
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers');
});

test('leaving a clean form does not ask', async () => {
  await setup();
  await router.push('/containers');
  await settle();
  assert.equal($('[role="dialog"]'), null);
  assert.equal(router.currentRoute.value.fullPath, '/containers');
});

test('warns on browser unload only while there are unapplied edits, and stops listening on unmount', async () => {
  const added = [];
  const removed = [];
  const add = window.addEventListener;
  const remove = window.removeEventListener;
  window.addEventListener = (type, fn, ...rest) => { added.push([type, fn]); return add.call(window, type, fn, ...rest); };
  window.removeEventListener = (type, fn, ...rest) => { removed.push([type, fn]); return remove.call(window, type, fn, ...rest); };
  try {
    await setup();
    const clean = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(clean);
    assert.equal(clean.defaultPrevented, false);

    await editImage();
    const dirty = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(dirty);
    assert.equal(dirty.defaultPrevented, true);

    const handler = added.find(([type]) => type === 'beforeunload')[1];
    wrapper.unmount();
    wrapper = null;
    assert.ok(removed.some(([type, fn]) => type === 'beforeunload' && fn === handler));
    const after = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(after);
    assert.equal(after.defaultPrevented, false);
  } finally {
    window.addEventListener = add;
    window.removeEventListener = remove;
  }
});

test('unmounting cancels a pending plan and ignores a late spec answer', async () => {
  await setup();
  await editImage();
  wrapper.unmount();
  wrapper = null;
  await tick(1000);
  assert.equal(plans().length, 0, 'the debounce timer was cleared');
});

// ─── route changes ───────────────────────────────────────────────────────────

test('switching to another container loads it fresh and ignores the old container\'s late answer', async () => {
  const gates = { c1: deferred(), c2: deferred() };
  await setup({
    routes: {
      'GET /api/containers/:id/spec': async (req) => {
        const id = req.path.split('/')[3];
        await gates[id].promise;
        return { body: specReply({ name: id === 'c1' ? 'first' : 'second', spec: { ...richSpec(), name: id === 'c1' ? 'first' : 'second' } }) };
      },
    },
  });
  assert.ok($('[aria-label="Loading the container"]'));
  await router.push('/containers/c2/edit');
  await settle();
  gates.c2.resolve();
  await settle();
  assert.equal($('h1').textContent, 'Edit second');
  gates.c1.resolve();
  await settle();
  assert.equal($('h1').textContent, 'Edit second', 'the stale answer for c1 was dropped');
  assert.equal(byLabel('Name').value, 'second');
});

test('moving between containers starts clean: the previous edits and plan are gone', async () => {
  await setup();
  await planned();
  assert.equal(plans().length, 1);
  router.push('/containers/c2/edit');
  await settle();
  button('Leave', $$('[role="dialog"]').find((d) => d.textContent.includes('Leave without applying?'))).click();
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers/c2/edit');
  assert.equal(byLabel('Image').value, 'registry.example.com/team/web:1.4.2');
  assert.match(panelText(), /Nothing has changed yet/);
  await tick(1000);
  assert.equal(plans().length, 1, 'no plan for the abandoned edit');
});

// ─── dialogs around the form ─────────────────────────────────────────────────

test('History opens the drawer for the container', async () => {
  await setup();
  headerButton('History').click();
  await settle();
  assert.equal(dialogTitle(), 'History');
  assert.equal(api.callsTo('GET', '/api/containers/c1/spec/history').length, 1);
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  await settle();
  assert.equal($('[role="dialog"]'), null);
});

test('after a reverted configuration the editor reloads and toasts', async () => {
  const rev = { id: 4, kind: 'apply', created_at: new Date().toISOString(), actor_name: 'a', image: 'x', changes: [{ path: 'image' }] };
  await setup({
    routes: {
      'GET /api/containers/:id/spec/history': { body: [rev] },
      'POST /api/containers/:id/spec/revert': (req) => (req.json.dry_run ? { body: planReply() } : { body: { status: 'applied', result: { message: 'Configuration restored', data: {} } } }),
    },
  });
  headerButton('History').click();
  await settle();
  button('Revert to this').click();
  await settle();
  button('Recreate container').click();
  await settle();
  button('Keep editing').click();
  await settle();
  assert.equal($('[role="dialog"]'), null);
  assert.equal(sharedState.toast.title, 'Reverted');
  assert.equal(sharedState.toast.message, 'Configuration restored');
  assert.equal(specLoads().length, 2);
});

test('Export compose opens the compose dialog', async () => {
  await setup();
  headerButton('Export compose').click();
  await settle();
  assert.equal(dialogTitle(), 'Compose service for web');
  assert.equal($('pre').textContent, 'services: {}');
  assert.equal(api.callsTo('GET', '/api/containers/c1/compose').length, 1);
});

test('Import docker run loads the parsed settings into the form and plans the difference', async () => {
  await setup({
    routes: {
      'POST /api/containers/parse-run': { body: { spec: { ...richSpec(), image: 'imported:9', env: [{ key: 'FROM_CLI', value: '1' }] }, warnings: [] } },
    },
  });
  headerButton('Import docker run').click();
  await settle();
  assert.equal(dialogTitle(), 'Import from docker run');
  setValue(byLabel('docker run command'), 'docker run imported:9');
  await settle(2);
  button('Read the command').click();
  await settle();
  button('Use these settings').click();
  await settle();

  assert.equal($('[role="dialog"]'), null);
  assert.equal(byLabel('Image').value, 'imported:9');
  assert.equal(sharedState.toast.title, 'Imported');
  await tick(450);
  assert.equal(plans().length, 1);
  assert.equal(plans()[0].json.spec.image, 'imported:9');
});

test('Duplicate copies the unsaved edits; Rename is blocked until they are applied or discarded', async () => {
  await setup({ routes: { 'POST /api/containers/:id/duplicate': { body: { status: 'applied', result: { data: { id: 'copy0123456789ab' } } } } } });
  assert.equal(headerButton('Rename…').disabled, false);
  await editImage('nginx:2');
  assert.equal(headerButton('Rename…').disabled, true);
  assert.equal(headerButton('Rename…').title, 'Apply or discard your changes first');
  assert.equal(headerButton('Duplicate…').title, 'The copy includes your unsaved changes');

  headerButton('Duplicate…').click();
  await settle();
  assert.match(text($('[role="dialog"]')), /copy is created with the changes currently in the editor/);
  button('Create copy').click();
  await settle();
  const dup = api.callsTo('POST', '/api/containers/c1/duplicate');
  assert.equal(dup.length, 1);
  assert.equal(dup[0].json.name, 'web-copy');
  assert.equal(dup[0].json.spec.image, 'nginx:2');
  button('Open the copy').click();
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers/copy0123456789ab');
  assert.equal($$('[role="dialog"]').some((d) => d.textContent.includes('Leave without applying?')), false, 'opening the copy does not prompt');
});

test('Duplicate does not include edits that have form problems', async () => {
  await setup();
  setValue(byLabel('Image'), '');
  await settle(2);
  headerButton('Duplicate…').click();
  await settle();
  assert.doesNotMatch(text($('[role="dialog"]')), /changes currently in the editor/);
});

test('Rename works on a clean form: toast and reload under the new name', async () => {
  await setup({ routes: { 'POST /api/containers/:id/rename': { body: { status: 'applied' } } } });
  headerButton('Rename…').click();
  await settle();
  setValue(byLabel('New name'), 'web-renamed');
  await settle(2);
  button('Rename', $('[role="dialog"]')).click();
  await settle();
  assert.deepEqual(api.callsTo('POST', '/api/containers/c1/rename').map((c) => c.json), [{ name: 'web-renamed' }]);
  button('Done').click();
  await settle();
  assert.equal(sharedState.toast.title, 'Renamed');
  assert.equal(sharedState.toast.message, 'The container is now called web-renamed');
  assert.equal(specLoads().length, 2);
  assert.equal($('[role="dialog"]'), null);
});

// ─── navigation within the form ──────────────────────────────────────────────

test('the section navigation scrolls to the section, respecting reduced motion', async () => {
  await setup();
  const calls = [];
  const original = HTMLElement.prototype.scrollIntoView;
  HTMLElement.prototype.scrollIntoView = function scrollIntoView(options) { calls.push([this.id, options]); };
  const originalMatch = window.matchMedia;
  try {
    button('Ports').click();
    assert.deepEqual(calls, [['section-ports', { behavior: 'smooth', block: 'start' }]]);
    window.matchMedia = () => ({ matches: true });
    button('Security').click();
    assert.deepEqual(calls[1], ['section-security', { behavior: 'auto', block: 'start' }]);
  } finally {
    HTMLElement.prototype.scrollIntoView = original;
    window.matchMedia = originalMatch;
  }
});

test('section edits are reflected in the page: sections share one form', async () => {
  await setup();
  setValue(byLabel('Memory limit'), '1g');
  await settle(2);
  await tick(450);
  assert.equal(plans().length, 1);
  assert.equal(plans()[0].json.spec.memory, 1073741824);
  assert.equal(plans()[0].json.spec.image, richSpec().image);
});

test('a revert that gives the container a new id moves the editor to it without a leave prompt, even with unapplied edits', async () => {
  const rev = { id: 4, kind: 'apply', created_at: new Date().toISOString(), actor_name: 'a', image: 'x', changes: [{ path: 'image' }] };
  await setup({
    routes: {
      'GET /api/containers/:id/spec/history': { body: [rev] },
      'POST /api/containers/:id/spec/revert': (req) => (req.json.dry_run ? { body: planReply() } : { body: { status: 'applied', result: { message: 'Restored', data: { id: 'reverted0123456789' } } } }),
    },
  });
  await editImage('nginx:3');
  headerButton('History').click();
  await settle();
  button('Revert to this').click();
  await settle();
  button('Recreate container').click();
  await settle();
  button('Keep editing').click();
  await settle();
  assert.equal(router.currentRoute.value.fullPath, '/containers/reverted0123456789/edit');
  assert.equal($$('[role="dialog"]').some((d) => d.textContent.includes('Leave without applying?')), false);
  assert.equal(specLoads('reverted0123456789').length, 1);
  assert.match(panelText(), /Nothing has changed yet/);
});
