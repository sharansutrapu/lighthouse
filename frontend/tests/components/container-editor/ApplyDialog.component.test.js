import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ApplyDialog from '../../../src/features/container-editor/ApplyDialog.vue';
import { interpretRun } from '../../../src/features/container-editor/editorChanges.js';
import { flush } from '../../helpers/mockApi.js';
import { $, $$, button, setValue, text, press } from './_helpers.js';

const recreate = { mode: 'recreate', blocked: false, blockers: [] };
const inPlace = { mode: 'in_place', blocked: false, blockers: [] };
const plan = {
  changes: [
    { path: 'privileged', section: 'security', kind: 'changed', risk: 'high', old: 'false', new: 'true' },
    { path: 'image', section: 'basics', kind: 'changed', risk: 'low', old: 'a', new: 'b' },
  ],
  findings: [],
};

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

function setup({ verdict = recreate, run, props = {} } = {}) {
  const calls = [];
  const runFn = run || (async () => interpretRun({ ok: true, status: 200, data: { status: 'applied', result: { message: 'ok', data: { id: 'abcdef0123456789' } } } }));
  const wrapper = mount(ApplyDialog, {
    attachTo: document.body,
    props: { verdict, plan, subject: 'web', run: async (o) => { calls.push(o); return runFn(o); }, ...props },
  });
  return { wrapper, calls };
}
const confirmButton = () => button('Recreate container') || button('Apply without restart');
const healthInput = () => $('input[type="number"]');

test('ApplyDialog confirm step explains a recreate, lists high-risk changes and the full change list', async () => {
  const { wrapper } = setup();
  await flush();
  assert.equal($('h2').textContent, 'Apply changes?');
  assert.match(text(), /The container will be recreated/);
  assert.match(text(), /within 60 seconds, the old one is restored/);
  const banner = $('.ce-banner-warn');
  assert.match(banner.querySelector('strong').textContent, /1 high-risk change/);
  assert.equal(banner.querySelectorAll('li').length, 1);
  assert.match(banner.textContent, /Privileged mode: false → true/);
  assert.equal($$('.ce-change').length, 2);
  assert.ok(healthInput());
  assert.ok($('.ce-check'), 'keep-old checkbox');
  wrapper.unmount();
});

test('ApplyDialog in-place mode offers to recreate instead and has no health timeout', async () => {
  const { wrapper } = setup({ verdict: inPlace });
  await flush();
  assert.equal(healthInput(), null);
  assert.match(text(), /applied in place/);
  assert.match(text(), /Recreate the container instead of updating it in place/);
  assert.doesNotMatch(text(), /Keep the old container/);
  assert.ok(button('Apply without restart'));
  wrapper.unmount();
});

test('ApplyDialog Cancel and Escape close without running anything', async () => {
  const { wrapper, calls } = setup();
  await flush();
  button('Cancel').click();
  assert.equal(wrapper.emitted('close').length, 1);
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.equal(wrapper.emitted('close').length, 2);
  assert.equal(calls.length, 0);
  wrapper.unmount();
});

test('ApplyDialog sends the chosen options, then shows the result and hands it to done', async () => {
  const { wrapper, calls } = setup();
  await flush();
  setValue($('input[maxlength="500"]'), '  bump image  ');
  setValue(healthInput(), '90');
  setValue($('.ce-check input'), true);
  await flush();
  confirmButton().click();
  await flush();

  assert.deepEqual(calls, [{ note: 'bump image', keepOld: true, healthTimeout: 90 }]);
  assert.equal($('h2').textContent, 'Result');
  assert.equal($('.badge').textContent, 'done');
  assert.match(text(), /abcdef012345/);
  assert.equal(button('Keep editing') !== undefined, true);

  button('Open container').click();
  assert.equal(wrapper.emitted('done').length, 1);
  assert.equal(wrapper.emitted('done')[0][0].newId, 'abcdef0123456789');
  button('Keep editing').click();
  assert.equal(wrapper.emitted('close').length, 1);
  wrapper.unmount();
});

test('ApplyDialog requests a forced recreate from an in-place plan and ignores keep-old', async () => {
  const { wrapper, calls } = setup({ verdict: inPlace, props: { defaultKeepOld: true } });
  await flush();
  setValue($('.ce-check input'), true);
  await flush();
  confirmButton().click();
  await flush();
  assert.deepEqual(calls, [{ note: '', keepOld: false, mode: 'recreate' }]);
  wrapper.unmount();
});

test('ApplyDialog starts from the supplied defaults', async () => {
  const { wrapper, calls } = setup({ props: { defaultKeepOld: true, defaultHealthTimeout: 120 } });
  await flush();
  assert.equal(healthInput().value, '120');
  assert.equal($('.ce-check input').checked, true);
  confirmButton().click();
  await flush();
  assert.deepEqual(calls, [{ note: '', keepOld: true, healthTimeout: 120 }]);
  wrapper.unmount();
});

test('ApplyDialog validates the health timeout: invalid values block confirming, valid ones allow it', async () => {
  const { wrapper, calls } = setup();
  await flush();
  for (const bad of ['0', '601', '1.5', '', '-3']) {
    setValue(healthInput(), bad);
    await flush();
    assert.equal(button('Recreate container').disabled, true, `"${bad}" is refused`);
    assert.match($('.ce-error').textContent, /Use 1 to 600 seconds\./);
  }
  button('Recreate container').click();
  assert.equal(calls.length, 0);

  for (const good of ['1', '600', '45']) {
    setValue(healthInput(), good);
    await flush();
    assert.equal(button('Recreate container').disabled, false, `"${good}" is accepted`);
    assert.equal($('.ce-error'), null);
  }
  wrapper.unmount();
});

test('ApplyDialog blocks a second submit and cannot be dismissed while the request runs', async () => {
  const gate = deferred();
  const { wrapper, calls } = setup({ run: () => gate.promise });
  await flush();
  const confirm = confirmButton();
  confirm.click();
  confirm.click();
  await flush();

  assert.equal(calls.length, 1, 'run was called once');
  assert.ok($('[role="status"][aria-label="Working"]'));
  assert.match(text(), /Recreating the container…/);
  assert.equal(button('Recreate container'), undefined, 'confirm button is gone while running');
  assert.equal(button('Cancel'), undefined);
  assert.equal($('[aria-label="Close dialog"]').disabled, true);

  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  $('.ce-modal-overlay').dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
  assert.equal(wrapper.emitted('close'), undefined, 'busy dialog stays open');

  gate.resolve(interpretRun({ ok: true, status: 200, data: { status: 'applied' } }));
  await flush();
  assert.equal($('h2').textContent, 'Result');
  wrapper.unmount();
});

test('ApplyDialog uses the in-place wording while running an in-place change', async () => {
  const gate = deferred();
  const { wrapper } = setup({ verdict: inPlace, run: () => gate.promise });
  await flush();
  confirmButton().click();
  await flush();
  assert.match(text(), /Updating…/);
  assert.match(text(), /This takes a moment/);
  gate.resolve(interpretRun({ ok: true, status: 200, data: { status: 'applied', result: { data: { mode: 'in_place' } } } }));
  await flush();
  assert.match(text(), /Updated in place/);
  wrapper.unmount();
});

test('ApplyDialog shows a rollback with its reason and offers only a way back to the editor', async () => {
  const run = async () => interpretRun({
    ok: false,
    status: 500,
    data: { status: 'rolled_back', result: { data: { reason: 'unhealthy after 60s', health_output: 'connection refused' } } },
    error: 'rolled back',
  });
  const { wrapper } = setup({ run });
  await flush();
  confirmButton().click();
  await flush();
  assert.match(text(), /Why it was rolled back/);
  assert.match(text(), /unhealthy after 60s/);
  assert.match($('pre').textContent, /connection refused/);
  assert.equal(button('Open container'), undefined);
  button('Back to the editor').click();
  assert.equal(wrapper.emitted('close').length, 1);
  assert.equal(wrapper.emitted('done'), undefined);
  wrapper.unmount();
});

test('ApplyDialog shows 4xx and 403 replies from the server as a failed result', async () => {
  for (const [status, data, shown] of [
    [400, { error: 'image is required' }, 'image is required'],
    [403, { status: 'denied', error: 'Only administrators may do this' }, 'Only administrators may do this'],
  ]) {
    const { wrapper } = setup({ run: async () => interpretRun({ ok: false, status, data, error: data.error }) });
    await flush();
    confirmButton().click();
    await flush();
    assert.match($('.ce-result-head .badge').textContent, /failed|not allowed/);
    assert.match(text(), new RegExp(shown));
    assert.equal(button('Open container'), undefined);
    wrapper.unmount();
  }
});

test('ApplyDialog turns a thrown error (network failure) into a failed result instead of hanging', async () => {
  const { wrapper } = setup({ run: async () => { throw new TypeError('Failed to fetch'); } });
  await flush();
  confirmButton().click();
  await flush();
  assert.equal($('[aria-label="Working"]'), null);
  assert.match(text(), /The change failed/);
  assert.match(text(), /The request could not be completed\./);
  assert.equal(button('Back to the editor') !== undefined, true);
  assert.equal(button('Open container'), undefined);
  wrapper.unmount();
});

test('ApplyDialog keeps focus inside: Tab from the last control wraps to the first', async () => {
  const { wrapper } = setup();
  await flush();
  const confirm = confirmButton();
  confirm.focus();
  const event = press($('[role="dialog"]'), 'Tab');
  assert.equal(event.defaultPrevented, true);
  wrapper.unmount();
});
