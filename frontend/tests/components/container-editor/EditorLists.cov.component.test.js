import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import RowList from '../../../src/features/container-editor/RowList.vue';
import ChangeList from '../../../src/features/container-editor/ChangeList.vue';
import TagList from '../../../src/features/container-editor/TagList.vue';

test('RowList: a row that cannot be removed and has no stated reason gets an empty title and a disabled button', () => {
  const wrapper = mount(RowList, { props: { rows: [{ id: 1 }, { id: 2 }], canRemove: (row) => row.id !== 1 } });
  const buttons = wrapper.findAll('.ce-icon-btn');
  assert.equal(buttons[0].attributes('disabled') !== undefined, true);
  assert.equal(buttons[0].attributes('title') ?? '', '');
  assert.equal(buttons[1].attributes('disabled'), undefined);
  assert.equal(buttons[1].attributes('title'), 'Remove');
  buttons[0].element.click();
  assert.equal(wrapper.emitted('remove'), undefined, 'a protected row is never removed');
  wrapper.unmount();
});

test('ChangeList: an unknown change kind falls back to a neutral symbol and a generic word', () => {
  const wrapper = mount(ChangeList, {
    props: { changes: [{ path: 'image', section: 'basics', kind: 'mystery', risk: 'low', old: 'a', new: 'b' }] },
  });
  assert.equal(wrapper.find('.ce-change-head span[aria-hidden="true"]').text(), '~');
  assert.equal(wrapper.find('.ce-sr-only').text(), 'changed');
  wrapper.unmount();
});

test('TagList: the defaults trim input, accept anything and flag nothing as dangerous', async () => {
  const wrapper = mount(TagList, { props: { modelValue: [], label: 'Tags' } });
  await wrapper.find('input').setValue('  alpha  ');
  await wrapper.find('.ce-tag-add button').trigger('click');
  assert.deepEqual(wrapper.emitted('update:modelValue'), [[['alpha']]]);
  await wrapper.setProps({ modelValue: ['alpha'] });
  assert.equal(wrapper.find('.ce-tag').classes().includes('ce-tag-danger'), false);
  wrapper.unmount();
});
