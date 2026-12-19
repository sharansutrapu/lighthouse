import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ChangesPanel from '../../../src/features/container-editor/ChangesPanel.vue';
import { planVerdict } from '../../../src/features/container-editor/editorChanges.js';

const plan = (over = {}) => ({
  changes: [{ path: 'image', section: 'basics', kind: 'changed', risk: 'low', old: 'a', new: 'b' }],
  findings: [],
  in_place_ok: false,
  recreate_required: true,
  ...over,
});

function mountPanel(props = {}) {
  const p = props.plan === undefined ? null : props.plan;
  return mount(ChangesPanel, {
    props: {
      verdict: planVerdict(p, { canForce: props.info?.can_force, forced: props.force }),
      info: { anonymous_volumes: [], can_force: false },
      dirty: true,
      ...props,
    },
  });
}
const applyButton = (w) => w.find('.ce-changes-foot .ce-btn-primary');
const discardButton = (w) => w.find('.ce-changes-foot .ce-btn-secondary');
const disabled = (el) => el.attributes('disabled') !== undefined;

test('ChangesPanel guides the user when nothing has changed', () => {
  const wrapper = mountPanel({ dirty: false });
  assert.match(wrapper.find('.ce-changes-body').text(), /Nothing has changed yet/);
  assert.equal(disabled(applyButton(wrapper)), true);
  assert.equal(disabled(discardButton(wrapper)), true);
  assert.equal(wrapper.find('.ce-changes-foot .ce-hint').text(), 'Make a change to enable Apply.');
  wrapper.unmount();
});

test('ChangesPanel is read-only for containers that cannot be edited', () => {
  const wrapper = mountPanel({ readOnly: true, dirty: false });
  assert.equal(wrapper.find('.ce-banner-info').text(), 'This container cannot be edited here.');
  assert.equal(wrapper.find('.ce-changes-foot .ce-hint').exists(), false);
  assert.equal(disabled(applyButton(wrapper)), true);
  wrapper.unmount();
});

test('ChangesPanel lists form problems (first six, then a count) and asks to fix them first', () => {
  const problems = Array.from({ length: 8 }, (_, i) => ({ path: `p${i}`, message: `Problem ${i}` }));
  const wrapper = mountPanel({ problems });
  const banner = wrapper.find('.ce-banner-error');
  assert.match(banner.find('strong').text(), /Fix 8 problems to see the changes/);
  const items = banner.findAll('li').map((li) => li.text());
  assert.equal(items.length, 7);
  assert.equal(items[0], 'Problem 0');
  assert.equal(items[5], 'Problem 5');
  assert.equal(items[6], 'and 2 more');
  assert.equal(wrapper.find('.ce-changes-foot .ce-hint').text(), 'Fix the problems above first.');
  assert.equal(disabled(applyButton(wrapper)), true);
  wrapper.unmount();

  const one = mountPanel({ problems: [problems[0]] });
  assert.match(one.find('strong').text(), /Fix 1 problem to see/);
  one.unmount();
});

test('ChangesPanel explains administrator-only settings with capitalised reasons', () => {
  const wrapper = mountPanel({ dangers: [{ key: 'privileged', reason: 'privileged mode gives host access' }] });
  const banner = wrapper.find('.ce-banner-error');
  assert.match(banner.find('strong').text(), /Only an administrator can make these changes/);
  assert.equal(banner.find('li').text(), 'Privileged mode gives host access.');
  assert.equal(wrapper.find('.ce-changes-foot .ce-hint').text(), 'Remove the settings only an administrator may add.');
  wrapper.unmount();
});

test('ChangesPanel names each kind of plan error and shows the server message', () => {
  const titles = {
    validation: 'The server rejected a value',
    dangerous: 'Only an administrator can make these changes',
    forbidden: 'Not permitted',
    not_found: 'Container not found',
    remote: 'Remote containers cannot be edited yet',
    error: 'The changes could not be checked',
  };
  for (const [kind, title] of Object.entries(titles)) {
    const wrapper = mountPanel({ planError: { kind, message: `msg for ${kind}` } });
    const banner = wrapper.find('.ce-banner-error');
    assert.equal(banner.find('strong').text(), title, kind);
    assert.match(banner.text(), new RegExp(`msg for ${kind}`));
    assert.equal(wrapper.find('.ce-changes-foot .ce-hint').text(), 'The changes could not be checked.');
    wrapper.unmount();
  }
});

test('ChangesPanel shows a progress state while the plan is being fetched', () => {
  const wrapper = mountPanel({ planning: true });
  const spinner = wrapper.find('.ce-changes-head [role="status"]');
  assert.equal(spinner.attributes('aria-label'), 'Checking the changes');
  assert.equal(wrapper.find('.ce-changes-body').text(), 'Checking the changes…');
  assert.equal(wrapper.find('.ce-changes-foot .ce-hint').text(), 'Checking the changes…');
  assert.equal(disabled(applyButton(wrapper)), true);
  wrapper.unmount();
});

test('ChangesPanel shows a recreate plan with its changes and findings, and emits apply', async () => {
  const wrapper = mountPanel({
    plan: plan({ findings: [{ code: 'port', severity: 'warn', message: 'Port 80 is in use' }] }),
    planCurrent: true,
    canApply: true,
  });
  assert.equal(wrapper.find('.ce-changes-head .badge').text(), '1 change');
  assert.match(wrapper.find('.ce-mode').text(), /will be recreated/);
  assert.equal(wrapper.find('.ce-mode').classes().includes('recreate'), true);
  assert.equal(wrapper.find('.ce-change strong').text(), 'Image');
  assert.match(wrapper.find('.ce-findings').text(), /warnPort 80 is in use/);
  assert.equal(applyButton(wrapper).text(), 'Review and recreate');
  assert.equal(wrapper.find('.ce-changes-content').classes().includes('ce-changes-stale'), false);

  await applyButton(wrapper).trigger('click');
  assert.equal(wrapper.emitted('apply').length, 1);
  wrapper.unmount();
});

test('ChangesPanel labels the button by apply mode', () => {
  const inPlace = mountPanel({ plan: plan({ in_place_ok: true }), planCurrent: true, canApply: true });
  assert.equal(applyButton(inPlace).text(), 'Review and apply (no restart)');
  assert.match(inPlace.find('.ce-mode').text(), /applied in place/);
  inPlace.unmount();

  const none = mountPanel({ plan: plan({ changes: [], recreate_required: false }), planCurrent: true });
  assert.equal(applyButton(none).text(), 'Apply changes');
  assert.match(none.find('.ce-mode').text(), /do not change anything/);
  assert.equal(none.find('.ce-changes-foot .ce-hint').text(), 'There is nothing to apply.');
  none.unmount();
});

test('ChangesPanel dims a stale plan and refuses to apply it', async () => {
  const wrapper = mountPanel({ plan: plan(), planCurrent: false, canApply: false });
  assert.equal(wrapper.find('.ce-changes-content').classes().includes('ce-changes-stale'), true);
  assert.equal(wrapper.find('.ce-changes-foot .ce-hint').text(), 'Checking the changes…');
  await applyButton(wrapper).trigger('click');
  assert.equal(wrapper.emitted('apply'), undefined);
  wrapper.unmount();
});

test('ChangesPanel Discard emits reset only when there are edits', async () => {
  const clean = mountPanel({ dirty: false });
  await discardButton(clean).trigger('click');
  assert.equal(clean.emitted('reset'), undefined);
  clean.unmount();

  const dirty = mountPanel({ dirty: true });
  await discardButton(dirty).trigger('click');
  assert.equal(dirty.emitted('reset').length, 1);
  dirty.unmount();
});

test('ChangesPanel offers to leave anonymous volume data behind for a recreate, and emits the choice', async () => {
  const info = { anonymous_volumes: [{ target: '/var/lib/db' }, { target: '/cache' }], can_force: false };
  const wrapper = mountPanel({ plan: plan(), planCurrent: true, info });
  const box = wrapper.find('.ce-check input');
  assert.match(wrapper.find('.ce-check').text(), /anonymous volumes\s+\(\/var\/lib\/db, \/cache\)/);
  assert.equal(box.element.checked, false);
  await box.setValue(true);
  assert.deepEqual(wrapper.emitted('update:acceptAnonymousLoss'), [[true]]);

  await wrapper.setProps({ acceptAnonymousLoss: true });
  assert.equal(wrapper.find('.ce-check input').element.checked, true);
  wrapper.unmount();
});

test('ChangesPanel hides the anonymous volume choice for in-place changes and singularises the text', () => {
  const info = { anonymous_volumes: [{ target: '/data' }], can_force: false };
  const inPlace = mountPanel({ plan: plan({ in_place_ok: true }), planCurrent: true, info });
  assert.equal(inPlace.find('.ce-check').exists(), false);
  inPlace.unmount();

  const recreate = mountPanel({ plan: plan(), planCurrent: true, info });
  assert.match(recreate.find('.ce-check').text(), /anonymous volume \(/);
  recreate.unmount();
});

test('ChangesPanel offers the administrator override only for an overridable block an admin may force', async () => {
  const blocking = plan({ findings: [{ code: 'x', severity: 'block', overridable: true, message: 'Image not found' }] });

  const admin = mountPanel({ plan: blocking, planCurrent: true, info: { anonymous_volumes: [], can_force: true } });
  assert.match(admin.find('.ce-check').text(), /Administrator override/);
  await admin.find('.ce-check input').setValue(true);
  assert.deepEqual(admin.emitted('update:force'), [[true]]);
  admin.unmount();

  const nonAdmin = mountPanel({ plan: blocking, planCurrent: true, info: { anonymous_volumes: [], can_force: false } });
  assert.equal(nonAdmin.find('.ce-check').exists(), false);
  assert.equal(nonAdmin.find('.ce-changes-foot .ce-hint').text(), 'This check blocks the change; an administrator can override it.');
  nonAdmin.unmount();

  const hard = plan({ findings: [{ code: 'x', severity: 'block', overridable: false, message: 'Nope' }] });
  const notOverridable = mountPanel({ plan: hard, planCurrent: true, info: { anonymous_volumes: [], can_force: true } });
  assert.equal(notOverridable.find('.ce-check').exists(), false);
  assert.equal(notOverridable.find('.ce-changes-foot .ce-hint').text(), 'Resolve the blocking checks first.');
  notOverridable.unmount();
});
