import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import ScheduleEditor from '../../../src/features/automation/ScheduleEditor.vue';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, setValue, settle, signIn, signOut } from './_helpers.js';

let api;
let wrapper;

async function setup(props = {}) {
  signIn();
  mock.timers.enable({ apis: ['setTimeout'] });
  api = mockApi({
    'GET /api/schedules/preview': { body: { description: 'At 03:00 every day', next: [] } },
    'POST /api/schedules': { status: 201, body: { id: 11 } },
  });
  wrapper = mount(ScheduleEditor, { attachTo: document.body, props });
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

test('without an operations list the editor still opens, with nothing to choose', async () => {
  await setup();
  assert.equal($('h2').textContent, 'New schedule');
  assert.equal($$('#sched-op option').length, 1);
});

test('a parameter that looks like a secret is refused with its own message', async () => {
  await setup({
    operations: [{ id: 'x.secret', title: 'Secret op', category: 'Misc', description: 'Has a key', risk: 'low', can_run: true, params: [{ name: 'api_key', type: 'string', label: 'API key', required: false }] }],
  });
  setValue($('#sched-name'), 'Keyed');
  await settle(2);
  setValue($('#sched-op'), 'x.secret');
  await settle(2);
  setValue($('#sched-param-api_key'), 'abc123');
  await settle(2);
  button('Create schedule').click();
  await settle();
  const messages = $$('.au-error[role="alert"]').map((e) => e.textContent);
  assert.deepEqual(messages, ['api_key looks like a secret; schedules cannot store secrets.']);
  assert.equal(api.callsTo('POST', '/api/schedules').length, 0);
});

test('the missed-run choice can be changed to "run once" and back to "skip"', async () => {
  await setup();
  const [skip, runOnce] = $$('input[name="sched-missed"]');
  assert.equal(skip.checked, true);
  setValue(runOnce, true);
  await settle(2);
  assert.equal($('input[name="sched-missed"]:checked').value, 'run_once');
  setValue(skip, true);
  await settle(2);
  assert.equal($('input[name="sched-missed"]:checked').value, 'skip');
});
