import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import Field from '../../../src/features/container-editor/Field.vue';

const input = (slot) => h('input', { id: slot.id, 'aria-describedby': slot.describedby, 'data-invalid': String(slot.invalid) });

function mountField(props) {
  return mount(Field, { props, slots: { default: input } });
}

test('Field links the label to the control through the generated id', () => {
  const wrapper = mountField({ label: 'Image' });
  const label = wrapper.find('label');
  const control = wrapper.find('input');
  assert.equal(label.text(), 'Image');
  assert.ok(control.attributes('id'));
  assert.equal(label.attributes('for'), control.attributes('id'));
  assert.equal(wrapper.find('.ce-req').exists(), false);
  wrapper.unmount();
});

test('Field marks required fields and hides the star from assistive technology', () => {
  const wrapper = mountField({ label: 'Name', required: true });
  const star = wrapper.find('.ce-req');
  assert.equal(star.text(), '*');
  assert.equal(star.attributes('aria-hidden'), 'true');
  wrapper.unmount();
});

test('Field renders no label, hint or error when none is given', () => {
  const wrapper = mountField({});
  assert.equal(wrapper.find('label').exists(), false);
  assert.equal(wrapper.find('.ce-hint').exists(), false);
  assert.equal(wrapper.find('.ce-error').exists(), false);
  assert.equal(wrapper.find('input').attributes('aria-describedby'), undefined);
  assert.equal(wrapper.find('input').attributes('data-invalid'), 'false');
  wrapper.unmount();
});

test('Field describes the control by its hint and error text', async () => {
  const wrapper = mountField({ label: 'Port', hint: 'From 1 to 65535' });
  const control = wrapper.find('input');
  const hint = wrapper.find('.ce-hint');
  assert.equal(hint.text(), 'From 1 to 65535');
  assert.equal(control.attributes('aria-describedby'), hint.attributes('id'));

  await wrapper.setProps({ error: 'Use a number.' });
  const error = wrapper.find('.ce-error');
  assert.equal(error.text(), 'Use a number.');
  assert.equal(error.attributes('role'), 'alert');
  assert.equal(control.attributes('data-invalid'), 'true');
  assert.deepEqual(control.attributes('aria-describedby').split(' '), [hint.attributes('id'), error.attributes('id')]);

  await wrapper.setProps({ error: '' });
  assert.equal(wrapper.find('.ce-error').exists(), false);
  assert.equal(control.attributes('data-invalid'), 'false');
  wrapper.unmount();
});

test('every Field instance in a page gets its own id', () => {
  // useId is unique per app, so two fields must live in one app to be compared.
  const Page = { render: () => [h(Field, { label: 'A' }, { default: input }), h(Field, { label: 'B' }, { default: input })] };
  const wrapper = mount(Page);
  const [a, b] = wrapper.findAll('input');
  assert.notEqual(a.attributes('id'), b.attributes('id'));
  const [la, lb] = wrapper.findAll('label');
  assert.equal(la.attributes('for'), a.attributes('id'));
  assert.equal(lb.attributes('for'), b.attributes('id'));
  wrapper.unmount();
});
