import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { h } from 'vue';
import { mount } from '@vue/test-utils';
import RowList from '../../../src/features/container-editor/RowList.vue';

const rows = () => [{ id: 'a', name: 'first' }, { id: 'b', name: 'second' }];
const rowSlot = ({ row, index }) => h('span', { class: 'cell' }, `${index}:${row.name}`);

function mountList(props = {}, slots = { default: rowSlot }) {
  return mount(RowList, { props: { rows: rows(), itemLabel: 'Variable', addLabel: 'Add variable', ...props }, slots });
}

test('RowList renders each row through the slot with an accessible group label', () => {
  const wrapper = mountList();
  const groups = wrapper.findAll('[role="group"]');
  assert.deepEqual(groups.map((g) => g.attributes('aria-label')), ['Variable 1', 'Variable 2']);
  assert.deepEqual(wrapper.findAll('.cell').map((c) => c.text()), ['0:first', '1:second']);
  assert.equal(wrapper.find('.ce-empty').exists(), false);
  wrapper.unmount();
});

test('RowList shows the empty text when there are no rows', () => {
  const wrapper = mountList({ rows: [], emptyText: 'No variables.' });
  assert.equal(wrapper.find('.ce-empty').text(), 'No variables.');
  assert.equal(wrapper.findAll('[role="group"]').length, 0);
  wrapper.unmount();
});

test('RowList emits add and remove with the row index', async () => {
  const wrapper = mountList();
  await wrapper.find('.ce-add').trigger('click');
  assert.equal(wrapper.find('.ce-add').text(), '+ Add variable');
  assert.equal(wrapper.emitted('add').length, 1);
  await wrapper.find('button[aria-label="Remove variable 2"]').trigger('click');
  assert.deepEqual(wrapper.emitted('remove'), [[1]]);
  wrapper.unmount();
});

test('RowList disabled blocks add and remove', async () => {
  const wrapper = mountList({ disabled: true });
  const buttons = wrapper.findAll('button');
  assert.equal(buttons.length, 3);
  assert.ok(buttons.every((b) => b.attributes('disabled') !== undefined));
  await buttons[0].trigger('click');
  await buttons[2].trigger('click');
  assert.equal(wrapper.emitted('add'), undefined);
  assert.equal(wrapper.emitted('remove'), undefined);
  wrapper.unmount();
});

test('RowList keeps rows that cannot be removed and explains why', async () => {
  const wrapper = mountList({
    canRemove: (row) => row.id !== 'a',
    removeReason: (row) => `${row.name} is primary`,
  });
  const [first, second] = wrapper.findAll('.ce-icon-btn');
  assert.equal(first.attributes('disabled') !== undefined, true);
  assert.equal(first.attributes('title'), 'first is primary');
  assert.equal(second.attributes('disabled'), undefined);
  assert.equal(second.attributes('title'), 'Remove');
  await first.trigger('click');
  assert.equal(wrapper.emitted('remove'), undefined);
  wrapper.unmount();
});

test('RowList addDisabled and hideAdd affect only the add button; the after slot renders', () => {
  const addDisabled = mountList({ addDisabled: true }, { default: rowSlot, after: () => h('p', { class: 'after' }, 'note') });
  assert.equal(addDisabled.find('.ce-add').attributes('disabled') !== undefined, true);
  assert.equal(addDisabled.find('button[aria-label="Remove variable 1"]').attributes('disabled'), undefined);
  assert.equal(addDisabled.find('.after').text(), 'note');
  addDisabled.unmount();

  const hidden = mountList({ hideAdd: true });
  assert.equal(hidden.find('.ce-add').exists(), false);
  hidden.unmount();
});
