import '../../helpers/dom.js';
import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi } from '../../helpers/mockApi.js';
import HistoryExtras from '../../../src/features/alerting/HistoryExtras.vue';
import { sharedState } from '../../../src/utils/sharedState.js';
import { $, $$, buttonByText, deferred, flush, resetState, setValue, signIn, submit } from './_helpers.js';

let wrapper;
let api;

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  api = null;
  sharedState.deploymentMode = 'standalone';
  resetState();
});

const entry = (over = {}) => ({ id: 12, node_id: 'edge-1', incident_id: 5, silence_id: null, ...over });
const deliveries = () => [
  { id: 1, channel: 'slack', target_label: 'hooks.slack.com', status: 'delivered', attempts: 1 },
  { id: 2, channel: 'email', target_label: '', status: 'failed', attempts: 3, error: 'SMTP 550 mailbox unavailable' },
  { id: 3, channel: 'ntfy', status: 'pending', attempts: 0 },
];

async function mountExtras(props = { entry: entry() }) {
  signIn({ id: 1, username: 'root', is_admin: true });
  wrapper = mount(HistoryExtras, { props, attachTo: document.body });
  await flush();
}

test('renders nothing without an entry and makes no request', async () => {
  api = mockApi({});
  await mountExtras({ entry: null });
  assert.equal($(wrapper, 'section'), null);
  assert.equal(api.calls.length, 0);
});

test('an entry without an id shows the hint but does not request deliveries', async () => {
  api = mockApi({});
  await mountExtras({ entry: { node_id: '', incident_id: 0 } });
  assert.equal(api.calls.length, 0);
  assert.match(wrapper.text(), /No per-destination record/);
});

test('lists each delivery with its status, target, attempts and error', async () => {
  api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': { body: deliveries() } });
  await mountExtras();
  assert.equal(api.calls[0].path, '/api/admin/alerts/history/12/deliveries');
  const items = $$(wrapper, '.al-deliveries li');
  assert.equal(items.length, 3);
  assert.match(items[0].textContent, /delivered/);
  assert.ok(items[0].querySelector('.badge-success'));
  assert.match(items[0].textContent, /slack · hooks\.slack\.com/);
  assert.match(items[0].textContent, /1 attempt\b/);
  assert.ok(items[1].querySelector('.badge-error'));
  assert.match(items[1].textContent, /3 attempts/);
  assert.match(items[1].textContent, /SMTP 550 mailbox unavailable/);
  assert.ok(items[2].querySelector('.badge-dim'));
  assert.equal($$(items[2], 'strong')[0].textContent, 'ntfy');
});

test('shows a loading line while the deliveries are fetched', async () => {
  const gate = deferred();
  api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': async () => { await gate.promise; return { body: [] }; } });
  await mountExtras();
  assert.match($(wrapper, '[aria-busy="true"]').textContent, /Loading the deliveries/);
  gate.release();
  await flush();
  assert.equal($(wrapper, '[aria-busy="true"]'), null);
});

test('empty deliveries explain themselves differently for muted and ordinary alerts', async () => {
  api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': { body: [] } });
  await mountExtras();
  assert.match(wrapper.text(), /predates delivery tracking, or no channel was enabled/);
  await wrapper.setProps({ entry: entry({ id: 13, silence_id: 7, delivery_status: 'suppressed_silence' }) });
  await flush();
  assert.match(wrapper.text(), /Nothing was sent: this alert was muted/);
  assert.match(wrapper.text(), /Muted by\s*silence #7/);
});

test('delivery errors (403, 500, network) are shown as alerts', async () => {
  for (const reply of [{ status: 403, body: { error: 'Administrator access required' } }, { status: 500, body: { error: 'history unavailable' } }, { networkError: true }]) {
    api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': reply });
    await mountExtras();
    assert.ok($(wrapper, '[role="alert"]').textContent.trim());
    assert.equal($(wrapper, '.al-deliveries'), null);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
  api = null;
});

test('the node row only shows on a hub; incident and silence rows follow the entry', async () => {
  api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': { body: [] } });
  await mountExtras({ entry: entry({ silence_id: 9 }) });
  assert.doesNotMatch(wrapper.text(), /edge-1/);
  assert.match(wrapper.text(), /Incident\s*#5/);
  assert.match(wrapper.text(), /Muted by\s*silence #9/);
  wrapper.unmount();

  sharedState.deploymentMode = 'hub';
  await mountExtras({ entry: entry({ incident_id: 0 }) });
  assert.match($(wrapper, 'code.al-code').textContent, /edge-1/);
  assert.doesNotMatch(wrapper.text(), /Incident/);
});

test('changing the entry reloads its deliveries and ignores a slower answer for the previous one', async () => {
  const slow = deferred();
  api = mockApi({
    'GET /api/admin/alerts/history/:id/deliveries': async (req) => {
      if (req.path.includes('/12/')) {
        await slow.promise;
        return { body: [{ id: 1, channel: 'slack-old', status: 'delivered', attempts: 1 }] };
      }
      return { body: [{ id: 2, channel: 'email-new', status: 'delivered', attempts: 1 }] };
    },
  });
  await mountExtras();
  await wrapper.setProps({ entry: entry({ id: 13 }) });
  await flush();
  assert.match(wrapper.text(), /email-new/);
  slow.release();
  await flush();
  assert.match(wrapper.text(), /email-new/);
  assert.doesNotMatch(wrapper.text(), /slack-old/);
});

test('the silence form offers 15 minutes to 7 days, starting at 1 hour', async () => {
  api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': { body: [] } });
  await mountExtras();
  const select = $(wrapper, '#al-silence-minutes');
  assert.equal(select.value, '60');
  assert.deepEqual($$(select, 'option').map((o) => o.textContent), ['15 minutes', '1 hour', '4 hours', '12 hours', '1 day', '3 days', '7 days']);
});

test('Silence posts the chosen duration, toasts and says until when', async () => {
  api = mockApi({
    'GET /api/admin/alerts/history/:id/deliveries': { body: [] },
    'POST /api/admin/alerts/history/:id/silence': { body: { ends_at: '2031-01-02T03:04:05Z' } },
  });
  await mountExtras();
  setValue($(wrapper, '#al-silence-minutes'), '240');
  submit($(wrapper, 'form'));
  await flush();
  const [call] = api.callsTo('POST', '/api/admin/alerts/history/12/silence');
  assert.deepEqual(call.json, { minutes: 240 });
  assert.match($(wrapper, '[role="status"]').textContent, /^Muted until /);
  assert.ok($(wrapper, '.al-ok'));
  assert.equal(sharedState.toast.title, 'Muted');
});

test('Silence without an end time answers a plain "Muted."; failures are shown and no toast is raised', async () => {
  let reply = { body: {} };
  api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': { body: [] }, 'POST /api/admin/alerts/history/:id/silence': () => reply });
  await mountExtras();
  submit($(wrapper, 'form'));
  await flush();
  assert.equal($(wrapper, '[role="status"]').textContent.trim(), 'Muted.');
  sharedState.toast.title = '';

  for (const bad of [{ status: 403, body: { error: 'Only administrators can silence' } }, { status: 400, body: { error: 'duration too long' } }, { networkError: true }]) {
    reply = bad;
    submit($(wrapper, 'form'));
    await flush();
    assert.ok($(wrapper, '.al-bad'));
    assert.ok($(wrapper, '[role="status"]').textContent.trim());
  }
  assert.equal(sharedState.toast.title, '');
});

test('the Silence button is disabled while the request runs so it is sent once', async () => {
  const gate = deferred();
  api = mockApi({
    'GET /api/admin/alerts/history/:id/deliveries': { body: [] },
    'POST /api/admin/alerts/history/:id/silence': async () => { await gate.promise; return { body: {} }; },
  });
  await mountExtras();
  submit($(wrapper, 'form'));
  await flush(1);
  assert.equal(buttonByText(wrapper, 'Muting').disabled, true);
  submit($(wrapper, 'form'));
  gate.release();
  await flush();
  assert.equal(api.callsTo('POST', '/api/admin/alerts/history/12/silence').length, 1);
});

test('unmounting while deliveries load is harmless', async () => {
  const gate = deferred();
  api = mockApi({ 'GET /api/admin/alerts/history/:id/deliveries': async () => { await gate.promise; return { body: deliveries() }; } });
  await mountExtras();
  wrapper.unmount();
  wrapper = null;
  gate.release();
  await flush();
});
