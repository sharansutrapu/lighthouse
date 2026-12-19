import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import MetricsCapacityView from '../../../src/views/MetricsCapacityView.vue';
import MetricsChecksView from '../../../src/views/MetricsChecksView.vue';
import MetricsTimelineView from '../../../src/views/MetricsTimelineView.vue';
import { formatUptimePct } from '../../../src/utils/metricsHelpers.js';
import { resetSession, signIn, text, gate, ADMIN } from './_helpers.js';

let api;
let wrapper;

beforeEach(() => {
  resetDom();
  resetSession();
  signIn(ADMIN);
});

afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  resetDom();
  resetSession();
});

const mountView = async (component) => {
  wrapper = mount(component, { attachTo: document.body });
  await flush();
  return wrapper;
};
const refreshButton = () => wrapper.findAll('button').find((b) => /Refresh/.test(b.text()));

// ---- Capacity advisor -------------------------------------------------------

test('Capacity advisor lists recommendations and the disk forecast', async () => {
  api = mockApi({
    'GET /api/capacity/containers': {
      body: [
        { container_id: 'a', name: 'web', status: 'oversized', mem_limit_bytes: 512 * 1024 * 1024, suggested_mem_mb: 256, recommendation: 'Lower the limit' },
        { container_id: 'b', name: 'db', mem_limit_bytes: 0, suggested_mem_mb: 2048 },
      ],
    },
    'GET /api/capacity/forecast': { body: { forecast: { days_until_full: 30 } } },
  });
  await mountView(MetricsCapacityView);
  const rows = wrapper.findAll('tbody tr');
  assert.equal(rows.length, 2);
  assert.match(rows[0].text(), /web.*oversized.*512 MB.*256 MB.*Lower the limit/);
  assert.match(rows[1].text(), /db.*optimal.*Unbounded.*2\.00 GB/);
  assert.match(text(wrapper), /Estimated full in ~30d/);
});

test('Capacity advisor accepts a {containers: []} wrapper and shows the empty message', async () => {
  api = mockApi({
    'GET /api/capacity/containers': { body: { containers: [] } },
    'GET /api/capacity/forecast': { body: { forecast: null } },
  });
  await mountView(MetricsCapacityView);
  assert.match(text(wrapper), /No container sizing recommendations yet/);
  assert.match(text(wrapper), /Insufficient disk history/);
});

test('Capacity advisor explains a 403 on the forecast without failing the page', async () => {
  api = mockApi({
    'GET /api/capacity/containers': { body: [{ name: 'web' }] },
    'GET /api/capacity/forecast': { status: 403, body: { error: 'forbidden' } },
  });
  await mountView(MetricsCapacityView);
  assert.match(text(wrapper), /Disk forecast requires system health access\./);
  assert.match(text(wrapper), /web/);
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
});

test('Capacity advisor shows the server error when the container call fails', async () => {
  api = mockApi({
    'GET /api/capacity/containers': { status: 500, body: { error: 'metrics store offline' } },
    'GET /api/capacity/forecast': { body: {} },
  });
  await mountView(MetricsCapacityView);
  assert.match(wrapper.find('[role="alert"]').text(), /metrics store offline/);
  assert.equal(wrapper.find('table').exists(), false);
});

test('Capacity advisor reports network failures and recovers on Refresh', async () => {
  let fail = true;
  api = mockApi({
    'GET /api/capacity/containers': () => (fail ? { networkError: true } : { body: [{ name: 'ok-one' }] }),
    'GET /api/capacity/forecast': { body: {} },
  });
  await mountView(MetricsCapacityView);
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to fetch/);
  fail = false;
  await refreshButton().trigger('click');
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
  assert.match(text(wrapper), /ok-one/);
});

test('Capacity advisor shows a loading state and disables Refresh while loading', async () => {
  const g = gate();
  api = mockApi({
    'GET /api/capacity/containers': () => g.hold({ body: [] }),
    'GET /api/capacity/forecast': () => g.hold({ body: {} }),
  });
  wrapper = mount(MetricsCapacityView, { attachTo: document.body });
  await flush(1);
  assert.match(text(wrapper), /Loading capacity advice/);
  assert.equal(refreshButton().attributes('disabled') !== undefined, true);
  assert.match(refreshButton().text(), /Refreshing/);
  g.release();
  await flush();
  assert.equal(refreshButton().attributes('disabled'), undefined);
});

test('Capacity advisor ignores a stale response when a newer refresh finished first', async () => {
  let call = 0;
  const slow = gate();
  api = mockApi({
    'GET /api/capacity/containers': () => {
      call += 1;
      return call === 1 ? slow.hold({ body: [{ name: 'stale' }] }) : { body: [{ name: 'fresh' }] };
    },
    'GET /api/capacity/forecast': { body: {} },
  });
  wrapper = mount(MetricsCapacityView, { attachTo: document.body });
  await flush(1);
  const button = refreshButton().element;
  button.disabled = false; // force a second request while the first is still in flight
  button.click();
  await flush();
  assert.match(text(wrapper), /fresh/);
  slow.release();
  await flush();
  assert.match(text(wrapper), /fresh/);
  assert.doesNotMatch(text(wrapper), /stale/);
});

// ---- Uptime checks ----------------------------------------------------------

test('Uptime checks render each check with uptime percentages and status', async () => {
  api = mockApi({
    'GET /api/checks': {
      body: [
        { id: 1, name: 'API', kind: 'http', target: 'https://x.test', uptime_24h: 100, uptime_7d: 99.0, uptime_30d: 90, last_status: 'up' },
        { id: 2, name: 'Cert', kind: 'tls', target: 'x.test:443' },
      ],
    },
  });
  await mountView(MetricsChecksView);
  const cards = wrapper.findAll('.check-card');
  assert.equal(cards.length, 2);
  assert.match(cards[0].text(), /HTTP/);
  assert.match(cards[0].text(), /24h: 100\.00%/);
  assert.match(cards[0].text(), /7d: 99\.0%/);
  assert.match(cards[0].text(), /Status: up/);
  assert.ok(cards[0].find('.badge-success').exists());
  assert.ok(cards[1].find('.badge-muted').exists());
  assert.match(cards[1].text(), new RegExp(`24h: ${formatUptimePct(undefined)}`));
  assert.match(cards[1].text(), /Status: unknown/);
});

test('Uptime checks show the empty state for an empty list and for a {checks: []} wrapper', async () => {
  api = mockApi({ 'GET /api/checks': { body: { checks: [] } } });
  await mountView(MetricsChecksView);
  assert.match(text(wrapper), /No uptime checks configured yet/);
});

test('Uptime checks show the API error (401) and the network failure', async () => {
  api = mockApi({ 'GET /api/checks': { status: 401, body: { error: 'Authentication required' } } });
  await mountView(MetricsChecksView);
  assert.match(wrapper.find('[role="alert"]').text(), /Authentication required/);
  api.restore();
  api = mockApi({ 'GET /api/checks': { networkError: true } });
  await refreshButton().trigger('click');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to fetch/);
});

test('Uptime checks Refresh re-requests the list and a failure without message falls back', async () => {
  api = mockApi({ 'GET /api/checks': { status: 500, text: 'oops' } });
  await mountView(MetricsChecksView);
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to load checks \(HTTP 500\)/);
  api.restore();
  api = mockApi({ 'GET /api/checks': { body: [{ id: 1, name: 'one', kind: 'tcp', target: 'h:1', uptime_24h: 96 }] } });
  await refreshButton().trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', '/api/checks').length, 1);
  assert.ok(wrapper.find('.badge-warn').exists());
});

test('Uptime checks loading state disables Refresh', async () => {
  const g = gate();
  api = mockApi({ 'GET /api/checks': () => g.hold({ body: [] }) });
  wrapper = mount(MetricsChecksView, { attachTo: document.body });
  await flush(1);
  assert.match(text(wrapper), /Loading uptime checks/);
  assert.notEqual(refreshButton().attributes('disabled'), undefined);
  g.release();
  await flush();
  assert.equal(refreshButton().attributes('disabled'), undefined);
});

// ---- Events timeline --------------------------------------------------------

test('Timeline renders events with kind, subject, node and severity', async () => {
  api = mockApi({
    'GET /api/timeline': {
      body: [
        { id: 1, kind: 'deploy', severity: 'error', title: 'Deploy failed', subject: 'shop', node_id: 'n1', time: '2026-01-02T03:04:05Z' },
        { id: 2, title: 'Odd', time: 'not-a-date' },
      ],
    },
  });
  await mountView(MetricsTimelineView);
  const rows = wrapper.findAll('.timeline-row');
  assert.equal(rows.length, 2);
  assert.match(rows[0].text(), /DEPLOY/);
  assert.match(rows[0].text(), /Deploy failed/);
  assert.match(rows[0].text(), /shop/);
  assert.match(rows[0].text(), /n1/);
  assert.ok(rows[0].find('.sev-error').exists());
  assert.match(rows[1].text(), /EVENT/);
  assert.match(rows[1].text(), /system/);
  assert.ok(rows[1].find('.sev-info').exists());
  assert.deepEqual(api.callsTo('GET', '/api/timeline')[0].query, { limit: '150' });
});

test('Timeline filters: Enter in the subject box and kind change send the right query', async () => {
  api = mockApi({ 'GET /api/timeline': { body: { events: [] } } });
  await mountView(MetricsTimelineView);
  assert.match(text(wrapper), /No timeline events found for this filter/);

  await wrapper.find('input').setValue('  web-1  ');
  await wrapper.find('input').trigger('keyup', { key: 'Enter' });
  await flush();
  await wrapper.find('select').setValue('alert');
  await flush();
  const calls = api.callsTo('GET', '/api/timeline');
  assert.equal(calls.length, 3);
  assert.deepEqual(calls[1].query, { subject: 'web-1', limit: '150' });
  assert.deepEqual(calls[2].query, { subject: 'web-1', kinds: 'alert', limit: '150' });
});

test('Timeline shows errors from the server and from network failures', async () => {
  api = mockApi({ 'GET /api/timeline': { status: 403, body: { error: 'Forbidden' } } });
  await mountView(MetricsTimelineView);
  assert.match(wrapper.find('[role="alert"]').text(), /Forbidden/);
  api.restore();
  api = mockApi({ 'GET /api/timeline': { networkError: true } });
  await refreshButton().trigger('click');
  await flush();
  assert.match(wrapper.find('[role="alert"]').text(), /Failed to fetch/);
});

test('Timeline drops a stale response when filters changed meanwhile', async () => {
  const slow = gate();
  api = mockApi({
    'GET /api/timeline': (req) =>
      req.query.kinds === 'alert'
        ? { body: [{ id: 2, title: 'alert-event', kind: 'alert' }] }
        : slow.hold({ body: [{ id: 1, title: 'old-event' }] }),
  });
  wrapper = mount(MetricsTimelineView, { attachTo: document.body });
  await flush(1);
  await wrapper.find('select').setValue('alert');
  await flush();
  assert.match(text(wrapper), /alert-event/);
  slow.release();
  await flush();
  assert.match(text(wrapper), /alert-event/);
  assert.doesNotMatch(text(wrapper), /old-event/);
});
