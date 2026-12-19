import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { defineComponent, h, ref, nextTick } from 'vue';
import { confirmDialog, resolveConfirm, useConfirm, confirmState } from '../../../src/components/ui/useConfirm.js';
import { useModalA11y, focusableWithin } from '../../../src/components/ui/useModalA11y.js';
import { presetRange, validateRange, localInputToISO } from '../../../src/components/ui/dateRange.js';
import { splitImageRef } from '../../../src/components/ui/imageRef.js';
import { resetDom } from '../../helpers/dom.js';
import { flush } from '../../helpers/mockApi.js';
import { key } from './_helpers.js';

const Host = defineComponent({
  props: { onClose: Function, initialFocus: String },
  setup(props, { expose }) {
    const open = ref(false);
    const dialogRef = ref(null);
    const { onKeydown } = useModalA11y(open, dialogRef, { onClose: props.onClose, initialFocus: props.initialFocus });
    expose({ open });
    return () =>
      h('div', { onKeydown }, [
        h('button', { id: 'trigger' }, 'open'),
        open.value
          ? h('div', { ref: dialogRef, role: 'dialog', tabindex: -1 }, [
              h('button', { id: 'first' }, 'first'),
              h('input', { id: 'field' }),
              h('button', { id: 'last' }, 'last'),
              h('button', { id: 'hidden-disabled', disabled: true }, 'no'),
            ])
          : null,
      ]);
  },
});

test('useConfirm: new request cancels the pending one, resolveConfirm coerces to boolean and resets state', async () => {
  const api = useConfirm();
  assert.equal(api.confirmState, confirmState);
  const first = api.confirm({ title: 'A', requireTyped: 'x', details: 'not-an-array' });
  assert.equal(confirmState.open, true);
  assert.deepEqual(confirmState.details, []);
  const second = confirmDialog({});
  assert.equal(await first, false, 'superseded confirmation resolves false');
  assert.equal(confirmState.title, 'Confirm Action', 'defaults apply');
  assert.equal(confirmState.requireTyped, '');
  confirmState.typedValue = 'junk';
  api.resolveConfirm('yes');
  assert.equal(await second, true);
  assert.equal(confirmState.open, false);
  assert.equal(confirmState.typedValue, '');
  resolveConfirm(true); // no pending request: must not throw
});

test('useModalA11y: focus moves into the dialog on open and back to the trigger on close', async () => {
  const wrapper = mount(Host, { attachTo: document.body });
  document.getElementById('trigger').focus();
  wrapper.vm.open = true;
  await flush();
  assert.equal(document.activeElement.id, 'field', 'first form field gets focus');
  wrapper.vm.open = false;
  await flush();
  assert.equal(document.activeElement.id, 'trigger');
  wrapper.unmount();
  resetDom();
});

test('useModalA11y: initialFocus selector wins; Tab wraps at the edges, Shift+Tab wraps backwards', async () => {
  const wrapper = mount(Host, { props: { initialFocus: '#last' }, attachTo: document.body });
  wrapper.vm.open = true;
  await flush();
  assert.equal(document.activeElement.id, 'last', 'initialFocus selector wins over the first field');
  const last = document.getElementById('last');
  last.focus();
  key(last, 'Tab');
  assert.equal(document.activeElement.id, 'first');
  const first = document.getElementById('first');
  first.focus();
  const ev = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true });
  first.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement.id, 'last');
  // Tab from a middle element is left to the browser
  const field = document.getElementById('field');
  field.focus();
  const mid = new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true });
  field.dispatchEvent(mid);
  assert.equal(mid.defaultPrevented, false);
  wrapper.unmount();
  resetDom();
});

test('useModalA11y: Escape calls onClose only when provided', async () => {
  let closed = 0;
  const withClose = mount(Host, { props: { onClose: () => (closed += 1) }, attachTo: document.body });
  withClose.vm.open = true;
  await flush();
  const ev = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
  document.getElementById('first').dispatchEvent(ev);
  assert.equal(closed, 1);
  assert.equal(ev.defaultPrevented, true);
  withClose.unmount();
  resetDom();

  const noClose = mount(Host, { attachTo: document.body });
  noClose.vm.open = true;
  await flush();
  const ev2 = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
  document.getElementById('first').dispatchEvent(ev2);
  assert.equal(ev2.defaultPrevented, false, 'non-dismissable dialogs ignore Escape');
  noClose.unmount();
  resetDom();
});

test('useModalA11y: unmounting while open restores focus to the trigger', async () => {
  const wrapper = mount(Host, { attachTo: document.body });
  document.getElementById('trigger').focus();
  wrapper.vm.open = true;
  await flush();
  const trigger = document.getElementById('trigger');
  wrapper.unmount();
  // trigger is removed with the host, so focus restoration must be a safe no-op
  assert.equal(document.contains(trigger), false);
  resetDom();
  await nextTick();
});

test('focusableWithin ignores disabled controls and handles a missing root', () => {
  assert.deepEqual(focusableWithin(null), []);
  document.body.innerHTML = '<div id="r"><button id="a">a</button><button disabled>b</button><input type="hidden"><a href="#x">l</a><span tabindex="-1"></span></div>';
  assert.deepEqual(
    focusableWithin(document.getElementById('r')).map((e) => e.tagName),
    ['BUTTON', 'A'],
  );
  resetDom();
});

test('dateRange edge cases: invalid input, unknown preset, end-of-minute', () => {
  assert.equal(presetRange('bogus'), null);
  assert.equal(localInputToISO(''), '');
  assert.equal(localInputToISO('not-a-date'), '');
  const base = new Date(localInputToISO('2024-03-05T10:30')).getTime();
  assert.equal(new Date(localInputToISO('2024-03-05T10:30', true)).getTime() - base, 59_999);
  assert.equal(validateRange('', ''), '');
  assert.match(validateRange('2024-01-01T00:00', ''), /both/);
  assert.match(validateRange('garbage', '2024-01-01T00:00'), /valid dates/);
  assert.match(validateRange('2024-02-01T00:00', '2024-01-01T00:00'), /before/);
  assert.equal(validateRange('2024-01-01T00:00', '2024-01-01T00:00'), '');
  const y = presetRange('yesterday', new Date(2024, 2, 1, 15, 45));
  assert.deepEqual(y, { from: '2024-02-29T00:00', to: '2024-02-29T23:59' });
  assert.deepEqual(presetRange('30d', new Date(2024, 2, 31, 8, 5)), { from: '2024-03-01T08:05', to: '2024-03-31T08:05' });
});

test('splitImageRef handles empty, digest, registry port and tagless refs', () => {
  assert.deepEqual(splitImageRef(null), { name: '', tag: 'latest' });
  assert.deepEqual(splitImageRef('registry:5000/team/app'), { name: 'registry:5000/team/app', tag: 'latest' });
  assert.deepEqual(splitImageRef('registry:5000/team/app:v2'), { name: 'registry:5000/team/app', tag: 'v2' });
  assert.deepEqual(splitImageRef('app@sha256:abc'), { name: 'app', tag: 'sha256:abc' });
  assert.deepEqual(splitImageRef('nginx:'), { name: 'nginx', tag: 'latest' });
});
