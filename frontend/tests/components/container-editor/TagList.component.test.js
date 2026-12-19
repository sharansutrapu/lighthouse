import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import TagList from '../../../src/features/container-editor/TagList.vue';

function mountTags(props = {}) {
  return mount(TagList, { props: { modelValue: ['NET_ADMIN'], label: 'Capabilities', ...props } });
}

async function type(wrapper, value) {
  await wrapper.find('input').setValue(value);
}

test('TagList renders chips for the current entries with a remove button each', () => {
  const wrapper = mountTags({ modelValue: ['A', 'B'] });
  assert.deepEqual(wrapper.findAll('.ce-tag span').map((s) => s.text()), ['A', 'B']);
  assert.equal(wrapper.find('ul').attributes('aria-label'), 'Capabilities, current entries');
  assert.ok(wrapper.find('button[aria-label="Remove A"]').exists());
  wrapper.unmount();
});

test('TagList renders no list when empty and Add is disabled until something is typed', async () => {
  const wrapper = mountTags({ modelValue: [] });
  assert.equal(wrapper.find('ul').exists(), false);
  const add = wrapper.find('.ce-tag-add button');
  assert.equal(add.attributes('disabled') !== undefined, true);
  await type(wrapper, '   ');
  assert.equal(wrapper.find('.ce-tag-add button').attributes('disabled') !== undefined, true);
  await type(wrapper, 'x');
  assert.equal(wrapper.find('.ce-tag-add button').attributes('disabled'), undefined);
  wrapper.unmount();
});

test('TagList adds a trimmed entry with the Add button and clears the input', async () => {
  const wrapper = mountTags();
  await type(wrapper, '  SYS_TIME ');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.deepEqual(wrapper.emitted('update:modelValue'), [[['NET_ADMIN', 'SYS_TIME']]]);
  assert.equal(wrapper.find('input').element.value, '');
  wrapper.unmount();
});

test('TagList adds on Enter without submitting an enclosing form', async () => {
  const wrapper = mountTags();
  await type(wrapper, 'CHOWN');
  const event = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
  wrapper.find('input').element.dispatchEvent(event);
  await wrapper.vm.$nextTick();
  assert.equal(event.defaultPrevented, true);
  assert.deepEqual(wrapper.emitted('update:modelValue')[0][0], ['NET_ADMIN', 'CHOWN']);
  wrapper.unmount();
});

test('TagList ignores Enter on an empty draft', async () => {
  const wrapper = mountTags();
  await wrapper.find('input').trigger('keydown', { key: 'Enter' });
  assert.equal(wrapper.emitted('update:modelValue'), undefined);
  assert.equal(wrapper.find('.ce-error').exists(), false);
  wrapper.unmount();
});

test('TagList refuses a duplicate with a message and keeps the draft', async () => {
  const wrapper = mountTags();
  await type(wrapper, 'NET_ADMIN');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.equal(wrapper.emitted('update:modelValue'), undefined);
  const error = wrapper.find('.ce-error');
  assert.equal(error.text(), 'NET_ADMIN is already in the list.');
  assert.equal(error.attributes('role'), 'alert');
  assert.equal(wrapper.find('input').attributes('aria-invalid'), 'true');
  assert.equal(wrapper.find('input').attributes('aria-describedby'), error.attributes('id'));
  assert.equal(wrapper.find('input').element.value, 'NET_ADMIN');
  wrapper.unmount();
});

test('TagList shows the check refusal, then accepts a valid value and clears the message', async () => {
  const wrapper = mountTags({ modelValue: [], check: (v) => (/^\d+$/.test(v) ? '' : 'Numbers only.') });
  await type(wrapper, 'abc');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.equal(wrapper.find('.ce-error').text(), 'Numbers only.');
  assert.equal(wrapper.emitted('update:modelValue'), undefined);

  await type(wrapper, '42');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.equal(wrapper.find('.ce-error').exists(), false);
  assert.deepEqual(wrapper.emitted('update:modelValue'), [[['42']]]);
  wrapper.unmount();
});

test('TagList normalizes what is typed before checking and adding', async () => {
  const wrapper = mountTags({ modelValue: [], normalize: (v) => v.trim().toUpperCase() });
  await type(wrapper, 'chown');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.deepEqual(wrapper.emitted('update:modelValue'), [[['CHOWN']]]);
  wrapper.unmount();
});

test('TagList removes an entry and clears a previous problem', async () => {
  const wrapper = mountTags({ modelValue: ['A', 'B', 'C'] });
  await type(wrapper, 'A');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.ok(wrapper.find('.ce-error').exists());
  await wrapper.find('button[aria-label="Remove B"]').trigger('click');
  assert.deepEqual(wrapper.emitted('update:modelValue'), [[['A', 'C']]]);
  assert.equal(wrapper.find('.ce-error').exists(), false);
  wrapper.unmount();
});

test('TagList flags dangerous chips and offers suggestions in a datalist', () => {
  const wrapper = mountTags({ modelValue: ['SYS_ADMIN', 'CHOWN'], isDangerous: (t) => t === 'SYS_ADMIN', suggestions: ['KILL', 'CHOWN'] });
  const chips = wrapper.findAll('.ce-tag');
  assert.equal(chips[0].classes().includes('ce-tag-danger'), true);
  assert.equal(chips[1].classes().includes('ce-tag-danger'), false);
  const input = wrapper.find('input');
  assert.equal(wrapper.find('datalist').attributes('id'), input.attributes('list'));
  assert.deepEqual(wrapper.findAll('option').map((o) => o.attributes('value')), ['KILL', 'CHOWN']);
  wrapper.unmount();
});

test('TagList shows the hint only while there is no problem; disabled blocks input', async () => {
  const wrapper = mountTags({ hint: 'Helpful words', modelValue: ['A'] });
  assert.equal(wrapper.find('.ce-hint').text(), 'Helpful words');
  await type(wrapper, 'A');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.equal(wrapper.find('.ce-hint').exists(), false);
  await wrapper.setProps({ disabled: true });
  assert.equal(wrapper.find('input').attributes('disabled') !== undefined, true);
  assert.equal(wrapper.find('button[aria-label="Remove A"]').attributes('disabled') !== undefined, true);
  wrapper.unmount();
});
