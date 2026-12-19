import '../../helpers/dom.js';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import LogTab from '../../../src/features/automation/LogTab.vue';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, $$, button, deferred, setValue, settle, signIn, signOut, text } from './_helpers.js';

let api;
let wrapper;

const ago = (ms) => new Date(Date.now() - ms).toISOString();
const entry = (id, over = {}) => ({
  id, time: ago(id * 60_000), rule_id: 7, rule_name: 'Restart web', subject: `web-${id}`, decision: 'fired', message: `did ${id}`, ...over,
});
const rules = [{ id: 7, name: 'Restart web' }, { id: 9, name: 'Clean disk' }];

async function setup({ log = { body: [entry(1), entry(2, { decision: 'dry_run', evidence: { restarts: 3, labels: { a: 1 } }, run_id: 42 }), entry(3, { rule_name: '', rule_id: 11, decision: 'weird_thing' })] }, props = {}, ruleList = { body: rules } } = {}) {
  signIn();
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] });
  api = mockApi({ 'GET /api/automation/log': log, 'GET /api/automation/rules': ruleList });
  wrapper = mount(LogTab, { attachTo: document.body, props });
  await settle();
}
const logCalls = () => api.callsTo('GET', '/api/automation/log');
const bodyRows = () => $$('tbody tr');

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  mock.timers.reset();
  signOut();
  resetDom();
});

test('LogTab loads the newest page and the rule filter, and shows a loading state first', async () => {
  const gate = deferred();
  await setup({ log: async () => { await gate.promise; return { body: [entry(1)] }; } });
  assert.equal($('[role="status"]').textContent, 'Loading the log…');
  assert.equal($('table'), null);
  gate.resolve();
  await settle();
  assert.equal($('[role="status"]'), null);
  assert.equal(logCalls().length, 1);
  assert.deepEqual(logCalls()[0].query, { limit: '100' });
  assert.deepEqual($$('#log-rule option').map((o) => o.textContent), ['All rules', 'Restart web', 'Clean disk']);
  assert.ok($$('#log-decision option').length > 5);
  assert.equal($('caption').textContent.trim(), 'Newest first');
});

test('LogTab shows what each rule decided, with a tone per decision', async () => {
  await setup();
  const rows = bodyRows();
  assert.equal(rows.length, 3);
  const cells = (row) => [...row.querySelectorAll('td')].map((td) => td.textContent.trim());
  assert.deepEqual(cells(rows[0]).slice(0, 5), ['1m ago', 'Restart web', 'web-1', 'Acted', 'did 1']);
  assert.ok(rows[0].querySelector('.badge-success'));
  assert.ok(rows[1].querySelector('.badge-dim'));
  assert.equal(cells(rows[2])[1], '#11', 'a rule without a name falls back to its id');
  assert.equal(cells(rows[2])[3], 'weird thing', 'an unknown decision is shown readably');
  assert.match(text(), /3 shown\. The log keeps 30 days\./);
});

test('LogTab offers evidence only for entries that have it and toggles it open and closed', async () => {
  await setup();
  assert.equal($$('tbody button').length, 1);
  const toggle = $('tbody button');
  assert.equal(toggle.getAttribute('aria-expanded'), 'false');
  toggle.click();
  await settle();
  assert.equal($('tbody button').getAttribute('aria-expanded'), 'true');
  const dl = text($('.au-evidence'));
  assert.match(dl, /restarts3/);
  assert.match(dl, /labels\{"a":1\}/, 'objects are shown as JSON');
  assert.match(dl, /operation run#42/);
  $('tbody button').click();
  await settle();
  assert.equal($('.au-evidence'), null);
});

test('LogTab explains an empty log, with and without filters', async () => {
  await setup({ log: { body: [] } });
  assert.equal($('h3').textContent, 'Nothing logged yet');
  assert.match(text(), /Once a rule sees something it could act on/);
  assert.equal($('table'), null);

  setValue($('#log-decision'), 'failed');
  await settle();
  assert.match(text(), /No decision matches these filters\./);
});

test('LogTab filters by rule and decision, sending them to the server and closing open evidence', async () => {
  await setup();
  $('tbody button').click();
  await settle();
  assert.ok($('.au-evidence'));

  setValue($('#log-rule'), '9');
  await settle();
  assert.deepEqual(logCalls().at(-1).query, { limit: '100', rule_id: '9' });
  assert.equal($('.au-evidence'), null);

  setValue($('#log-decision'), 'denied');
  await settle();
  assert.deepEqual(logCalls().at(-1).query, { limit: '100', rule_id: '9', decision: 'denied' });

  setValue($('#log-rule'), '');
  setValue($('#log-decision'), '');
  await settle();
  assert.deepEqual(logCalls().at(-1).query, { limit: '100' });
});

test('LogTab starts filtered on the rule it was opened from and follows a changed rule', async () => {
  await setup({ props: { initialRuleId: 9 } });
  assert.equal($('#log-rule').value, '9');
  assert.deepEqual(logCalls()[0].query, { limit: '100', rule_id: '9' });

  await wrapper.setProps({ initialRuleId: 7 });
  await settle();
  assert.equal($('#log-rule').value, '7');
  assert.equal(logCalls().at(-1).query.rule_id, '7');

  await wrapper.setProps({ initialRuleId: null });
  await settle();
  assert.equal($('#log-rule').value, '');
  assert.equal(logCalls().at(-1).query.rule_id, undefined);
});

test('LogTab pages back in time with "Load older" until a short page arrives', async () => {
  const full = Array.from({ length: 100 }, (_, i) => entry(500 - i));
  await setup({ log: (req) => (req.query.before ? { body: [entry(300), entry(299)] } : { body: full }) });
  assert.equal(bodyRows().length, 100);
  button('Load older').click();
  await settle();
  assert.equal(logCalls().at(-1).query.before, '401', 'the cursor is the id of the oldest row shown');
  assert.equal(bodyRows().length, 102);
  assert.equal(button('Load older'), undefined, 'a short page means there is no more');
  assert.match(text(), /102 shown/);
});

test('LogTab shows a load failure with Try again, for 401, 403, 500 and network errors', async () => {
  for (const [route, message] of [
    [{ status: 401, body: { error: 'Authentication required' } }, 'Authentication required'],
    [{ status: 403, body: { error: 'Not allowed' } }, 'Not allowed'],
    [{ status: 500, body: {} }, 'Request failed (HTTP 500)'],
    [{ networkError: true }, 'The server is unreachable.'],
  ]) {
    await setup({ log: route });
    assert.equal($('[role="alert"]').textContent.trim().startsWith('Could not load the log: ' + message), true, message);
    assert.equal($('table'), null);
    wrapper.unmount();
    api.restore();
    mock.timers.reset();
  }

  let attempt = 0;
  await setup({ log: () => (++attempt === 1 ? { status: 500, body: { error: 'boom' } } : { body: [entry(1)] }) });
  button('Try again').click();
  await settle();
  assert.equal($('[role="alert"]'), null);
  assert.equal(bodyRows().length, 1);
});

test('LogTab keeps the rows it has when a refresh fails and says the log may be out of date', async () => {
  let fail = false;
  await setup({ log: () => (fail ? { status: 500, body: { error: 'database busy' } } : { body: [entry(1)] }) });
  fail = true;
  button('Refresh').click();
  await settle();
  assert.equal(bodyRows().length, 1);
  assert.equal($('.au-error').textContent, 'Could not refresh the log: database busy');
  fail = false;
  button('Refresh').click();
  await settle();
  assert.equal($('.au-error'), null);
});

test('LogTab keeps working when the rule list cannot be loaded', async () => {
  await setup({ ruleList: { status: 403, body: { error: 'no' } } });
  assert.deepEqual($$('#log-rule option').map((o) => o.textContent), ['All rules']);
  assert.equal(bodyRows().length, 3);
});

test('LogTab ignores a slow answer for an earlier filter', async () => {
  const slow = deferred();
  await setup({
    log: async (req) => {
      if (req.query.rule_id === '7') {
        await slow.promise;
        return { body: [entry(1, { message: 'answer for rule 7' })] };
      }
      return { body: [entry(2, { message: 'answer for rule 9' })] };
    },
    ruleList: { body: rules },
  });
  setValue($('#log-rule'), '7');
  await settle();
  setValue($('#log-rule'), '9');
  await settle();
  assert.match(text(), /answer for rule 9/);
  slow.resolve();
  await settle();
  assert.match(text(), /answer for rule 9/);
  assert.doesNotMatch(text(), /answer for rule 7/);
});

test('LogTab disables Refresh while loading', async () => {
  const gate = deferred();
  await setup({ log: async () => { await gate.promise; return { body: [] }; } });
  assert.equal(button('Refresh').disabled, true);
  gate.resolve();
  await settle();
  assert.equal(button('Refresh').disabled, false);
});

test('LogTab refreshes every 30 seconds unless hidden and stops after unmount', async () => {
  await setup();
  assert.equal(logCalls().length, 1);
  mock.timers.tick(30000);
  await settle();
  assert.equal(logCalls().length, 2);

  Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
  mock.timers.tick(30000);
  await settle();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
  assert.equal(logCalls().length, 2);

  wrapper.unmount();
  wrapper = null;
  mock.timers.tick(120000);
  await settle();
  assert.equal(logCalls().length, 2);
});
