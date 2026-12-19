import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import RuleWizard from '../../../src/features/automation/RuleWizard.vue';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, setValue, settle, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;

async function setup({ props = {}, trigger = { text: 'null' } } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  api = mockApi({ 'GET /api/automation/triggers': trigger });
  wrapper = mount(RuleWizard, { attachTo: document.body, props });
  await settle();
}

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('a null trigger list and no operations leave an empty but usable first step', async () => {
  await setup();
  assert.equal($('[role="alert"]'), null);
  assert.equal($$('input[name="wizard-trigger"]').length, 0);
  assert.equal($('h2').textContent, 'New automation rule');
});

test('the action can be switched between running an operation and only notifying', async () => {
  await setup();
  const [operation, notify] = $$('input[name="wizard-action"]');
  assert.equal(operation.checked, true);
  setValue(notify, true);
  await settle(2);
  assert.equal(notify.checked, true);
  setValue(operation, true);
  await settle(2);
  assert.equal(operation.checked, true);
});

test('a trigger without target or defaults, and an operation without params, are handled', async () => {
  await setup({
    props: {
      operations: [
        { id: 'x.bare', title: 'Bare op', category: 'Misc', description: 'No params key', risk: 'low', can_run: true },
        { id: 'x.box', title: 'Box op', category: 'Misc', description: 'Needs a container', risk: 'low', can_run: true, params: [{ name: 'container', type: 'container', label: 'Container', required: true }] },
      ],
    },
    trigger: { body: [{ type: 'plain', title: 'Plain trigger', description: 'Bare minimum', available: true }] },
  });
  const radio = $$('input[name="wizard-trigger"]')[0];
  setValue(radio, true);
  await settle(2);
  assert.equal(radio.checked, true);
  setValue($('#wizard-op'), 'x.bare');
  await settle(2);
  assert.equal($('#wizard-op').value, 'x.bare');
  setValue($('#wizard-op'), 'x.box');
  await settle(2);
  assert.equal($('#wizard-op').value, 'x.box');
  assert.equal($('[role="alert"]'), null);
});

test('the enabled switch on the last step can be turned off', async () => {
  await setup();
  const enabled = $$('input[type="checkbox"]').find((c) => c.closest('label')?.textContent.includes('A switched-off rule is kept'));
  assert.equal(enabled.checked, true);
  setValue(enabled, false);
  await settle(2);
  assert.equal(enabled.checked, false);
  assert.ok(text().includes('Enabled'));
});
