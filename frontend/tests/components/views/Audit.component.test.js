import '../../helpers/dom.js';
import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { mockApi, flush } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import Audit from '../../../src/views/Audit.vue';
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

const entry = (id, extra = {}) => ({
  id,
  timestamp: '2026-01-02T03:04:05Z',
  username: 'alice',
  actor_type: 'user',
  category: 'auth',
  action: 'login',
  resource: `res-${id}`,
  status: 'success',
  message: `message ${id}`,
  ...extra,
});

async function mountAudit() {
  wrapper = mount(Audit, { attachTo: document.body });
  await flush();
  return wrapper;
}

test('Audit renders the page header and the number of loaded events', async () => {
  api = mockApi({ 'GET /api/admin/audit': { body: { items: [entry(1), entry(2), entry(3)], has_more: false } } });
  await mountAudit();
  assert.match(text(wrapper), /Audit logs/);
  assert.equal(wrapper.find('.page-hero-stat-val').text(), '3');
  assert.equal(wrapper.findAll('tr.audit-row').length, 3);
  assert.match(text(wrapper), /res-2/);
  const [request] = api.callsTo('GET', '/api/admin/audit');
  assert.equal(request.query.limit, '50');
  assert.match(request.headers.authorization, /^Bearer /);
});

test('Audit shows an empty state and a zero count when there are no events', async () => {
  api = mockApi({ 'GET /api/admin/audit': { body: { items: [] } } });
  await mountAudit();
  assert.equal(wrapper.find('.page-hero-stat-val').text(), '0');
  assert.match(text(wrapper), /No Audit Logs Found/);
});

test('Audit surfaces the server error message when loading fails (403) and keeps the count at zero', async () => {
  api = mockApi({ 'GET /api/admin/audit': { status: 403, body: { error: 'Admin access required' } } });
  await mountAudit();
  assert.match(wrapper.find('[role="alert"]').text(), /Admin access required/);
  assert.equal(wrapper.find('.page-hero-stat-val').text(), '0');
});

test('Audit reports an unreachable server on network failure and Retry reloads', async () => {
  let attempts = 0;
  api = mockApi({
    'GET /api/admin/audit': () => {
      attempts += 1;
      return attempts === 1 ? { networkError: true } : { body: { items: [entry(9)] } };
    },
  });
  await mountAudit();
  assert.match(wrapper.find('[role="alert"]').text(), /Could not reach the server/);
  const retry = wrapper.findAll('button').find((b) => b.text() === 'Retry');
  await retry.trigger('click');
  await flush();
  assert.equal(wrapper.find('[role="alert"]').exists(), false);
  assert.equal(wrapper.find('.page-hero-stat-val').text(), '1');
});

test('Audit "Load more" appends the next page using the returned cursor', async () => {
  api = mockApi({
    'GET /api/admin/audit': (req) =>
      req.query.cursor
        ? { body: { items: [entry(3), entry(4)], has_more: false } }
        : { body: { items: [entry(1), entry(2)], has_more: true, next_cursor: 2 } },
  });
  await mountAudit();
  const more = wrapper.findAll('button').find((b) => /Load more events/.test(b.text()));
  assert.ok(more, 'load more is offered while has_more is true');
  await more.trigger('click');
  await flush();
  assert.equal(api.callsTo('GET', '/api/admin/audit')[1].query.cursor, '2');
  assert.equal(wrapper.findAll('tr.audit-row').length, 4);
  assert.equal(wrapper.find('.page-hero-stat-val').text(), '4');
  assert.equal(wrapper.findAll('button').some((b) => /Load more events/.test(b.text())), false);
});

test('Audit ignores a late response after being unmounted', async () => {
  const g = gate();
  api = mockApi({ 'GET /api/admin/audit': () => g.hold({ body: { items: [entry(1)] } }) });
  wrapper = mount(Audit, { attachTo: document.body });
  await flush(1);
  wrapper.unmount();
  wrapper = null;
  g.release();
  await flush();
  assert.equal(document.body.querySelectorAll('.audit-row').length, 0);
});
