import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ParamFields from '../../../src/features/automation/ParamFields.vue';
import { operations } from './_helpers.js';

const op = (id) => operations().find((o) => o.id === id);

// mountFields behaves like v-model: whatever the component emits becomes the new value.
function mountFields(props = {}) {
  const wrapper = mount(ParamFields, {
    props: {
      modelValue: {},
      operation: op('images.prune'),
      ...props,
      'onUpdate:modelValue': (value) => wrapper.setProps({ modelValue: value }),
    },
  });
  return wrapper;
}
const last = (wrapper) => wrapper.emitted('update:modelValue').at(-1)[0];

test('ParamFields renders nothing without an operation and a hint when it has no parameters', () => {
  const none = mountFields({ operation: null });
  assert.equal(none.html(), '<!--v-if-->');
  none.unmount();

  const empty = mountFields({ operation: op('system.ping') });
  assert.equal(empty.text(), 'This operation takes no parameters.');
  empty.unmount();
});

test('ParamFields renders each parameter with the right control and marks required ones', () => {
  const wrapper = mountFields();
  const labels = wrapper.findAll('label').map((l) => l.text());
  assert.deepEqual(labels, ['Older than (days)', 'Mode *', 'Dry run onlyReport only.', 'Note']);
  assert.equal(wrapper.find('#param-older_than_days').attributes('inputmode'), 'numeric');
  assert.equal(wrapper.find('#param-older_than_days').attributes('placeholder'), 'For example 30');
  assert.equal(wrapper.find('#param-note').attributes('inputmode'), undefined);
  assert.deepEqual(wrapper.findAll('#param-mode option').map((o) => o.attributes('value')), ['', 'safe', 'all']);
  assert.equal(wrapper.find('input[type="checkbox"]').exists(), true);
  wrapper.unmount();
});

test('ParamFields shows the current values', () => {
  const wrapper = mountFields({ modelValue: { older_than_days: '30', mode: 'all', dry: 'true', note: 'x' } });
  assert.equal(wrapper.find('#param-older_than_days').element.value, '30');
  assert.equal(wrapper.find('#param-mode').element.value, 'all');
  assert.equal(wrapper.find('input[type="checkbox"]').element.checked, true);
  assert.equal(wrapper.find('#param-note').element.value, 'x');
  wrapper.unmount();
});

test('ParamFields emits a new object for text, enum and boolean changes without mutating the old one', async () => {
  const original = { mode: 'safe' };
  const wrapper = mountFields({ modelValue: original });
  await wrapper.find('#param-older_than_days').setValue('14');
  assert.deepEqual(last(wrapper), { mode: 'safe', older_than_days: '14' });
  await wrapper.find('#param-mode').setValue('all');
  assert.deepEqual(last(wrapper), { mode: 'all', older_than_days: '14' });
  await wrapper.find('input[type="checkbox"]').setValue(true);
  assert.equal(last(wrapper).dry, 'true');
  await wrapper.find('input[type="checkbox"]').setValue(false);
  assert.equal(last(wrapper).dry, '', 'unchecking clears the value instead of storing "false"');
  assert.deepEqual(original, { mode: 'safe' });
  wrapper.unmount();
});

test('ParamFields shows validation messages next to the parameter and flags it invalid', () => {
  const wrapper = mountFields({ errors: { 'param:mode': 'Mode is required.', 'param:older_than_days': 'Older than (days) must be a whole number.' } });
  const alerts = wrapper.findAll('[role="alert"]').map((a) => a.text());
  assert.deepEqual(alerts, ['Older than (days) must be a whole number.', 'Mode is required.']);
  assert.equal(wrapper.find('#param-mode').attributes('aria-invalid'), 'true');
  assert.equal(wrapper.find('#param-older_than_days').attributes('aria-invalid'), 'true');
  assert.equal(wrapper.find('#param-note').attributes('aria-invalid'), 'false');
  wrapper.unmount();
});

test('ParamFields offers placeholders for text values in rules, only the container one when a container triggers', async () => {
  const withContainer = mountFields({ containerTrigger: true, modelValue: { note: 'was ' } });
  const group = withContainer.find('[role="group"]');
  assert.deepEqual(group.findAll('button').map((b) => b.text()), ['{{container}}', '{{node}}', '{{reason}}']);
  assert.equal(withContainer.findAll('[role="group"]').length, 1, 'int and enum parameters get none');
  await group.findAll('button')[2].trigger('click');
  assert.equal(last(withContainer).note, 'was {{reason}}');
  withContainer.unmount();

  const noContainer = mountFields();
  assert.deepEqual(noContainer.find('[role="group"]').findAll('button').map((b) => b.text()), ['{{node}}', '{{reason}}']);
  noContainer.unmount();

  const schedule = mountFields({ mode: 'schedule' });
  assert.equal(schedule.find('[role="group"]').exists(), false, 'a schedule has fixed values only');
  schedule.unmount();
});

test('ParamFields lets a rule act on the triggering container or on a fixed one', async () => {
  const wrapper = mountFields({ operation: op('container.restart'), containerTrigger: true, modelValue: {} });
  const [trigger, fixed] = wrapper.findAll('input[type="radio"]');
  assert.equal(trigger.element.checked, true, 'defaults to the triggering container');
  assert.equal(wrapper.find('input.au-input').exists(), false);

  await trigger.trigger('change');
  assert.deepEqual(last(wrapper), { container: '{{container}}' });

  await fixed.trigger('change');
  assert.deepEqual(last(wrapper), { container: '' }, 'switching to a fixed container clears the placeholder');
  const input = wrapper.find('input.au-input');
  assert.equal(input.attributes('aria-label'), 'Container: container name or ID');
  await input.setValue('web-1');
  assert.deepEqual(last(wrapper), { container: 'web-1' });
  assert.equal(wrapper.findAll('input[type="radio"]')[1].element.checked, true);

  await wrapper.findAll('input[type="radio"]')[0].trigger('change');
  assert.deepEqual(last(wrapper), { container: '{{container}}' });
  assert.equal(wrapper.find('input.au-input').exists(), false);
  wrapper.unmount();
});

test('ParamFields recognises an existing fixed container and keeps the fixed choice while it is empty', async () => {
  const wrapper = mountFields({ operation: op('container.restart'), containerTrigger: true, modelValue: { container: 'db' } });
  assert.equal(wrapper.findAll('input[type="radio"]')[1].element.checked, true);
  assert.equal(wrapper.find('input.au-input').element.value, 'db');
  await wrapper.findAll('input[type="radio"]')[1].trigger('change');
  await wrapper.find('input.au-input').setValue('');
  assert.equal(wrapper.findAll('input[type="radio"]')[1].element.checked, true, 'an emptied box does not flip back to "triggering"');
  wrapper.unmount();
});

test('ParamFields forgets remembered choices when the operation changes', async () => {
  const wrapper = mountFields({ operation: op('container.restart'), containerTrigger: true, modelValue: {} });
  await wrapper.findAll('input[type="radio"]')[1].trigger('change');
  assert.equal(wrapper.findAll('input[type="radio"]')[1].element.checked, true);
  await wrapper.setProps({ operation: { ...op('container.restart'), id: 'container.stop' }, modelValue: {} });
  assert.equal(wrapper.findAll('input[type="radio"]')[0].element.checked, true);
  wrapper.unmount();
});

test('ParamFields shows a container parameter as a plain text box in a schedule', async () => {
  const wrapper = mountFields({ operation: op('container.restart'), mode: 'schedule', modelValue: {} });
  assert.equal(wrapper.findAll('input[type="radio"]').length, 0);
  await wrapper.find('#param-container').setValue('web');
  assert.deepEqual(last(wrapper), { container: 'web' });
  wrapper.unmount();
});

test('ParamFields uses the id prefix so two forms on a page do not collide', () => {
  const wrapper = mountFields({ idPrefix: 'sched-param' });
  assert.ok(wrapper.find('#sched-param-mode').exists());
  assert.equal(wrapper.find('label[for="sched-param-mode"]').exists(), true);
  wrapper.unmount();
});
