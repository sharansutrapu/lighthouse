import test from 'node:test';
import assert from 'node:assert/strict';
import { nextTick } from 'vue';
import { useContainerEditor } from '../src/features/container-editor/useContainerEditor.js';
import { richSpec } from './editor-fixtures.js';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const settle = async () => {
  await nextTick();
  await sleep(40);
  await nextTick();
};

const okPlan = (tag = 'image', extra = {}) => ({
  ok: true,
  status: 200,
  error: '',
  data: {
    changes: [{ path: tag, section: 'basics', kind: 'changed', old: 'a', new: 'b', risk: 'medium' }],
    recreate_required: true,
    in_place_ok: false,
    findings: [],
    ...extra,
  },
});

function fakeApi({ info = {}, plan = () => okPlan(), apply, spec = richSpec(), getSpec } = {}) {
  const calls = { plan: [], apply: [] };
  return {
    calls,
    getSpec: getSpec || (async () => ({
      ok: true, status: 200, error: '',
      data: { id: 'abc', name: 'web', image: spec.image, state: 'running', spec, editable: true, platform: false, findings: [], anonymous_volumes: [], can_edit_dangerous: false, can_force: false, ...info },
    })),
    planSpec: async (id, body, options, signal) => {
      calls.plan.push({ id, spec: body, options, signal });
      return plan(body, calls.plan.length);
    },
    applySpec: async (id, body, options) => {
      calls.apply.push({ id, spec: body, options });
      return apply ? apply(body, options) : { ok: true, status: 200, error: '', data: { status: 'applied', run: {}, result: { message: 'done', data: {} } } };
    },
  };
}

async function open(options = {}) {
  const api = fakeApi(options);
  const editor = useContainerEditor(() => 'abc', { api, debounceMs: 5 });
  assert.equal(await editor.load(), true);
  await settle();
  return { api, editor, form: editor.state.form };
}

test('loading builds the form and does not ask for a plan', async () => {
  const { api, editor } = await open();
  assert.equal(editor.state.info.name, 'web');
  assert.ok(!('spec' in editor.state.info), 'the spec is kept apart from the container info');
  assert.equal(editor.dirty.value, false);
  assert.equal(editor.canApply.value, false);
  assert.equal(api.calls.plan.length, 0);
  editor.stop();
});

test('quick edits cause one plan request for the final state', async () => {
  const { api, editor, form } = await open();
  form.image = 'nginx:1';
  await nextTick();
  form.image = 'nginx:12';
  await nextTick();
  form.image = 'nginx:123';
  assert.equal(editor.state.planning, true);
  await settle();
  assert.equal(api.calls.plan.length, 1);
  assert.equal(api.calls.plan[0].spec.image, 'nginx:123');
  assert.equal(api.calls.plan[0].id, 'abc');
  assert.equal(editor.dirty.value, true);
  assert.equal(editor.planCurrent.value, true);
  assert.equal(editor.canApply.value, true);
  assert.equal(editor.state.planning, false);
  editor.stop();
});

test('an edit made after the plan makes it stale until the next answer', async () => {
  const { editor, form } = await open();
  form.image = 'nginx:2';
  await settle();
  assert.equal(editor.canApply.value, true);
  form.image = 'nginx:3';
  await nextTick();
  assert.equal(editor.planCurrent.value, false, 'the old plan no longer describes the form');
  assert.equal(editor.canApply.value, false, 'and cannot be applied');
  assert.ok(editor.state.plan, 'but it stays visible while the new one is fetched');
  await settle();
  assert.equal(editor.canApply.value, true);
  editor.stop();
});

test('a slow answer to an older request never overwrites a newer one', async () => {
  let releaseFirst;
  const plan = (_spec, n) => (n === 1
    ? new Promise((resolve) => { releaseFirst = () => resolve(okPlan('old-answer')); })
    : Promise.resolve(okPlan('new-answer')));
  const { editor, form } = await open({ plan });
  form.image = 'nginx:a';
  await settle();
  form.image = 'nginx:b';
  await settle();
  assert.equal(editor.state.plan.changes[0].path, 'new-answer');
  releaseFirst();
  await settle();
  assert.equal(editor.state.plan.changes[0].path, 'new-answer');
  assert.equal(editor.planCurrent.value, true);
  editor.stop();
});

test('an invalid form is not sent to the server', async () => {
  const { api, editor, form } = await open();
  form.image = 'nginx:1';
  await settle();
  assert.equal(api.calls.plan.length, 1);
  form.ports.push({ id: 'x', host_ip: '', host_port: '', container_port: '99999', protocol: 'tcp' });
  await settle();
  assert.equal(api.calls.plan.length, 1, 'no request while the form has problems');
  assert.ok(editor.problemCount.value > 0);
  assert.equal(editor.state.plan, null);
  assert.equal(editor.canApply.value, false);
  form.ports.pop();
  await settle();
  assert.equal(api.calls.plan.length, 2);
  assert.equal(editor.canApply.value, true);
  editor.stop();
});

test('going back to the original state clears the plan', async () => {
  const { api, editor, form } = await open();
  const original = form.image;
  form.image = 'nginx:9';
  await settle();
  assert.ok(editor.state.plan);
  form.image = original;
  await settle();
  assert.equal(editor.dirty.value, false);
  assert.equal(editor.state.plan, null);
  assert.equal(api.calls.plan.length, 1);
  editor.stop();
});

test('plan failures are shown and recover on the next good answer', async () => {
  let fail = true;
  const plan = () => (fail
    ? { ok: false, status: 400, error: 'image: is not a valid image reference', data: { error: 'image: is not a valid image reference', field: 'image' } }
    : okPlan());
  const { editor, form } = await open({ plan });
  form.hostname = 'host-a';
  await settle();
  assert.equal(editor.state.planError.kind, 'validation');
  assert.equal(editor.canApply.value, false);
  fail = false;
  form.hostname = 'host-b';
  await settle();
  assert.equal(editor.state.planError, null);
  assert.equal(editor.canApply.value, true);
  editor.stop();
});

test('blocking findings stop Apply unless an administrator overrides an overridable one', async () => {
  const blocked = (spec, n) => okPlan('image', { findings: [{ severity: 'block', code: 'compose_managed', message: 'managed by compose', overridable: true }] });
  const user = await open({ plan: blocked, info: { can_force: false } });
  user.form.image = 'nginx:5';
  await settle();
  assert.equal(user.editor.verdict.value.blocked, true);
  assert.equal(user.editor.canApply.value, false);
  user.editor.state.force = true;
  assert.equal(user.editor.canApply.value, false, 'a user who is not an administrator cannot force');
  user.editor.stop();

  const admin = await open({ plan: blocked, info: { can_force: true, can_edit_dangerous: true } });
  admin.form.image = 'nginx:5';
  await settle();
  assert.equal(admin.editor.canApply.value, false);
  admin.editor.state.force = true;
  assert.equal(admin.editor.canApply.value, true);
  admin.editor.stop();
});

test('a non-administrator cannot introduce a dangerous setting, an administrator can', async () => {
  const user = await open();
  user.form.privileged = true;
  await settle();
  assert.deepEqual(user.editor.dangers.value.map((d) => d.key), ['privileged']);
  assert.equal(user.api.calls.plan.length, 0, 'the plan is not even requested');
  assert.equal(user.editor.canApply.value, false);
  user.form.privileged = false;
  user.form.tty = true;
  await settle();
  assert.deepEqual(user.editor.dangers.value, []);
  assert.equal(user.editor.canApply.value, true);
  user.editor.stop();

  const admin = await open({ info: { can_edit_dangerous: true } });
  admin.form.privileged = true;
  await settle();
  assert.deepEqual(admin.editor.dangers.value, []);
  assert.equal(admin.editor.canApply.value, true);
  admin.editor.stop();
});

test('a setting the container already has is not an introduced danger', async () => {
  const spec = richSpec();
  spec.privileged = true;
  const { editor, form } = await open({ spec });
  form.tty = true;
  await settle();
  assert.deepEqual(editor.dangers.value, []);
  assert.equal(editor.canApply.value, true);
  form.privileged = false;
  await settle();
  assert.equal(editor.canApply.value, true, 'removing a danger is always allowed');
  editor.stop();
});

test('the platform container is never editable', async () => {
  const { api, editor, form } = await open({ info: { editable: false, platform: true } });
  form.image = 'nginx:7';
  await settle();
  assert.equal(api.calls.plan.length, 0);
  assert.equal(editor.canApply.value, false);
  editor.stop();
});

test('reset returns to the loaded configuration', async () => {
  const { editor, form } = await open();
  form.image = 'nginx:8';
  form.env.push({ id: 'n', key: 'NEW', value: '1', masked: false, wasMasked: false });
  await settle();
  assert.equal(editor.dirty.value, true);
  editor.reset();
  await settle();
  assert.equal(editor.dirty.value, false);
  assert.equal(editor.state.plan, null);
  editor.stop();
});

test('importing a docker run keeps the name and shows up as changes', async () => {
  const { api, editor } = await open();
  editor.importSpec({ ...richSpec(), name: 'other', image: 'redis:7' });
  await settle();
  assert.equal(editor.draft.value.name, 'web');
  assert.equal(editor.draft.value.image, 'redis:7');
  assert.equal(api.calls.plan.at(-1).spec.name, 'web');
  editor.stop();
});

test('applying sends the draft, forces only for administrators, and reports the outcome', async () => {
  const apply = async () => ({
    ok: false, status: 422, error: 'rolled back: the new container reported unhealthy',
    data: { status: 'rolled_back', run: {}, findings: [], result: { message: '', data: { reason: 'the new container reported unhealthy', health_output: 'nope' } } },
  });
  const { api, editor, form } = await open({ apply, info: { can_force: false } });
  form.image = 'nginx:6';
  await settle();
  editor.state.force = true;
  editor.state.options.keepOld = true;
  const result = await editor.apply({ note: 'try it' });
  assert.equal(editor.state.applying, false);
  assert.equal(result.state, 'rolled_back');
  assert.equal(result.reason, 'the new container reported unhealthy');
  const sent = api.calls.apply[0];
  assert.equal(sent.spec.image, 'nginx:6');
  assert.equal(sent.options.note, 'try it');
  assert.equal(sent.options.keepOld, true);
  assert.equal(sent.options.force, false, 'force is only sent for someone who may use it');
  editor.stop();
});

test('load failures keep their status so the page can explain them', async () => {
  for (const [status, error] of [[404, 'Container not found'], [403, 'This action is not permitted for this account.'], [501, 'remote editing is not supported yet']]) {
    const api = fakeApi({ getSpec: async () => ({ ok: false, status, error, data: { error } }) });
    const editor = useContainerEditor(() => 'abc', { api, debounceMs: 5 });
    assert.equal(await editor.load(), false);
    assert.equal(editor.state.loadStatus, status);
    assert.equal(editor.state.loadError, error);
    assert.equal(editor.state.form, null);
    assert.equal(editor.canApply.value, false);
    editor.stop();
  }
});

test('an edit the server finds to have no effect cannot be applied', async () => {
  const { editor, form } = await open({ plan: () => okPlan('image', { changes: [], recreate_required: false }) });
  form.image = 'nginx:11';
  await settle();
  assert.equal(editor.planCurrent.value, true);
  assert.equal(editor.verdict.value.mode, 'none');
  assert.equal(editor.canApply.value, false);
  editor.stop();
});

test('changing a plan-relevant option re-plans', async () => {
  const { api, editor, form } = await open();
  form.image = 'nginx:10';
  await settle();
  assert.equal(api.calls.plan.length, 1);
  editor.state.options.acceptAnonymousLoss = true;
  await settle();
  assert.equal(api.calls.plan.length, 2);
  assert.equal(api.calls.plan[1].options.acceptAnonymousLoss, true);
  editor.stop();
});

test('reloading the same container keeps the form on screen', async () => {
  const { editor, form } = await open();
  const pending = editor.load();
  assert.equal(editor.state.loading, false, 'no skeleton for a background reload');
  assert.equal(editor.state.form, form);
  assert.equal(await pending, true);
  assert.notEqual(editor.state.form, form, 'the reloaded form replaces the old one');
  editor.stop();
});

test('another container starts from a clean slate and an older answer is dropped', async () => {
  let id = 'abc';
  const releases = [];
  const base = fakeApi();
  const api = {
    ...base,
    getSpec: (requested) => new Promise((resolve) => {
      releases.push(() => base.getSpec().then((res) => resolve({ ...res, data: { ...res.data, name: requested } })));
    }),
  };
  const editor = useContainerEditor(() => id, { api, debounceMs: 5 });
  const first = editor.load();
  releases[0]();
  assert.equal(await first, true);
  id = 'def';
  const second = editor.load();
  assert.equal(editor.state.form, null);
  assert.equal(editor.state.loading, true);
  const third = editor.load();
  releases[2]();
  assert.equal(await third, true);
  releases[1]();
  assert.equal(await second, false, 'the superseded load reports nothing');
  assert.equal(editor.state.info.name, 'def');
  editor.stop();
});
