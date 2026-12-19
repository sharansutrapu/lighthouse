import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ChangeList from '../../../src/features/container-editor/ChangeList.vue';

const change = (over) => ({ path: 'image', section: 'basics', kind: 'changed', risk: 'low', old: 'a', new: 'b', ...over });

test('ChangeList renders nothing for an empty plan', () => {
  const wrapper = mount(ChangeList);
  assert.equal(wrapper.findAll('section').length, 0);
  wrapper.unmount();
});

test('ChangeList groups changes by section in form order with a risk badge per change', () => {
  const wrapper = mount(ChangeList, {
    props: {
      changes: [
        change({ path: 'privileged', section: 'security', risk: 'high', old: 'false', new: 'true' }),
        change({ path: 'image', section: 'basics', risk: 'medium' }),
        change({ path: 'env.LOG_LEVEL', section: 'env', kind: 'added', old: '', new: 'debug' }),
      ],
    },
  });
  const groups = wrapper.findAll('section');
  assert.deepEqual(groups.map((g) => g.attributes('aria-label')), ['Basics changes', 'Environment changes', 'Security changes']);
  assert.equal(groups[0].find('h3 .badge').text(), 'medium');
  assert.equal(groups[0].find('h3 .badge').classes().includes('badge-warning'), true);
  assert.equal(groups[2].find('h3 .badge').classes().includes('badge-error'), true);
  assert.equal(groups[2].find('li .badge').text(), 'high risk');
  wrapper.unmount();
});

test('ChangeList labels paths in words and shows old/new values', () => {
  const wrapper = mount(ChangeList, { props: { changes: [change({ path: 'env.LOG_LEVEL', section: 'env', old: 'info', new: 'debug' })] } });
  assert.equal(wrapper.find('strong').text(), 'Variable LOG_LEVEL');
  assert.equal(wrapper.find('del').text(), 'info');
  assert.equal(wrapper.find('ins').text(), 'debug');
  wrapper.unmount();
});

test('ChangeList shows only the side that has a value and a text alternative for the symbol', () => {
  const wrapper = mount(ChangeList, {
    props: {
      changes: [
        change({ path: 'env.A', section: 'env', kind: 'added', old: '', new: '1' }),
        change({ path: 'env.B', section: 'env', kind: 'removed', old: '2', new: '' }),
        change({ path: 'env.C', section: 'env', kind: 'changed', old: '', new: '' }),
      ],
    },
  });
  const items = wrapper.findAll('li');
  assert.equal(items[0].find('del').exists(), false);
  assert.equal(items[0].find('ins').text(), '1');
  assert.equal(items[0].find('.ce-sr-only').text(), 'added');
  assert.equal(items[1].find('ins').exists(), false);
  assert.equal(items[1].find('del').text(), '2');
  assert.equal(items[1].find('.ce-sr-only').text(), 'removed');
  assert.equal(items[2].find('.ce-change-values').exists(), false);
  assert.equal(items[0].find('[aria-hidden="true"]').text(), '+');
  wrapper.unmount();
});

test('ChangeList flags in-place changes and falls back to the basics section', () => {
  const wrapper = mount(ChangeList, { props: { changes: [change({ section: undefined, in_place: true })] } });
  assert.equal(wrapper.find('section').attributes('aria-label'), 'Basics changes');
  assert.equal(wrapper.find('.badge-dim').text(), 'in place');
  wrapper.unmount();
});
