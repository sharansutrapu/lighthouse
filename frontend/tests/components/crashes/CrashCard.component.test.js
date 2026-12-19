import '../../helpers/dom.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mount } from '@vue/test-utils';
import { createRouter, createMemoryHistory } from 'vue-router';
import CrashCard from '../../../src/features/crashes/CrashCard.vue';
import { mockApi } from '../../helpers/mockApi.js';
import { resetDom } from '../../helpers/dom.js';
import { $, crash, deferred, settle, signIn, signOut, text } from './_helpers.js';

const Blank = { render: () => null };
let api;
let wrapper;

async function setup({ container = { name: 'web', state: 'running' }, routes = {} } = {}) {
  signIn();
  api = mockApi({
    'GET /api/containers/:name/crashes': { body: { reports: [crash(1, { reason: 'oom', loop_count: 3, exit_code: 137, signal: 'SIGKILL' })] } },
    'GET /api/crashes/:id': { body: { explanation: { summary: 'It ran out of memory.' } } },
    ...routes,
  });
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/:p(.*)*', component: Blank }] });
  router.push('/');
  await router.isReady();
  wrapper = mount(CrashCard, { attachTo: document.body, props: { container }, global: { plugins: [router] } });
  await settle();
}
const crashLists = () => api.calls.filter((c) => /\/crashes$/.test(c.path) && c.path.startsWith('/api/containers/'));

test.afterEach(() => {
  wrapper?.unmount();
  wrapper = null;
  api?.restore();
  signOut();
  resetDom();
});

test('CrashCard shows the latest crash of the container: reason, loop, exit, title, summary and a link', async () => {
  await setup();
  assert.equal($('h2').textContent, 'Why did it restart?');
  const badges = [...document.querySelectorAll('.cc-head .badge')].map((b) => b.textContent);
  assert.deepEqual(badges, ['Out of memory', '3× in 10 min']);
  assert.ok($('.cc-head .badge-error'), 'a crash loop is critical');
  assert.match($('.cc-when').textContent, /5m ago · Exit 137 \(SIGKILL\)/);
  assert.equal($('.cc-title').textContent, 'web exited with code 1 (#1)');
  assert.equal($('.cc-summary').textContent, 'It ran out of memory.');
  assert.equal($('.cc-link').getAttribute('href'), '/crashes/1');
  assert.equal($('.cc-link').textContent, 'View the full crash report →');
  assert.equal($('section').getAttribute('aria-labelledby'), $('h2').id);
});

test('CrashCard asks for exactly one report of the container, with its name encoded, then the full report', async () => {
  await setup({ container: { name: 'my web/1', state: 'running' } });
  assert.equal(api.calls[0].method, 'GET');
  assert.equal(api.calls[0].path, '/api/containers/my%20web%2F1/crashes');
  assert.deepEqual(api.calls[0].query, { limit: '1' });
  assert.equal(api.calls[1].path, '/api/crashes/1');
  assert.equal(api.calls[0].headers.authorization.startsWith('Bearer '), true);
});

test('CrashCard clips a long summary to 320 characters', async () => {
  await setup({ routes: { 'GET /api/crashes/:id': { body: { explanation: { summary: `${'word '.repeat(100)}` } } } } });
  const summary = $('.cc-summary').textContent;
  assert.equal(summary.length <= 320, true);
  assert.ok(summary.endsWith('…'));
});

test('CrashCard shows nothing when the container has no crash reports', async () => {
  await setup({ routes: { 'GET /api/containers/:name/crashes': { body: { reports: [] } } } });
  assert.equal($('section'), null);
  assert.equal(api.calls.length, 1, 'no second request without a report');
});

test('CrashCard stays silent on any failure of the list request (401, 403, 404, 500, network, odd body)', async () => {
  for (const route of [
    { status: 401, body: { error: 'expired' } },
    { status: 403, body: { error: 'no' } },
    { status: 404, body: {} },
    { status: 500, body: {} },
    { networkError: true },
    { body: { reports: null } },
    { body: null },
  ]) {
    await setup({ routes: { 'GET /api/containers/:name/crashes': route } });
    assert.equal($('section'), null);
    assert.equal($('[role="alert"]'), null, 'a card that cannot be filled in never nags');
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('CrashCard still shows the report when the explanation cannot be loaded', async () => {
  for (const route of [{ status: 500, body: {} }, { status: 403, body: {} }, { networkError: true }, { body: { explanation: {} } }]) {
    await setup({ routes: { 'GET /api/crashes/:id': route } });
    assert.ok($('section'));
    assert.equal($('.cc-summary'), null);
    assert.equal($('.cc-title').textContent.length > 0, true);
    wrapper.unmount();
    api.restore();
  }
  wrapper = null;
});

test('CrashCard does not ask about a remote container or one without a name', async () => {
  await setup({ container: { name: 'edge', is_remote: true } });
  assert.equal(api.calls.length, 0);
  assert.equal($('section'), null);
  wrapper.unmount();
  api.restore();

  await setup({ container: null });
  assert.equal(api.calls.length, 0);
  assert.equal($('section'), null);
});

test('CrashCard shows no loop badge for a one-off crash and a calm badge for an unhealthy stop', async () => {
  await setup({ routes: { 'GET /api/containers/:name/crashes': { body: { reports: [crash(1, { reason: 'unhealthy', loop_count: 0 })] } } } });
  assert.deepEqual([...document.querySelectorAll('.cc-head .badge')].map((b) => b.textContent), ['Unhealthy']);
  assert.ok($('.cc-head .badge-warning'));
});

test('CrashCard replaces the card at once when another container is shown, and loads its report', async () => {
  const slow = deferred();
  await setup({
    routes: {
      'GET /api/containers/:name/crashes': async (req) => {
        if (req.path.includes('/web/')) return { body: { reports: [crash(1, { title: 'web crashed' })] } };
        await slow.promise;
        return { body: { reports: [crash(2, { container_name: 'db', title: 'db crashed' })] } };
      },
    },
  });
  assert.equal($('.cc-title').textContent, 'web crashed');
  await wrapper.setProps({ container: { name: 'db', state: 'running' } });
  await settle();
  assert.equal($('section'), null, "the other container's report does not linger while loading");
  slow.resolve();
  await settle();
  assert.equal($('.cc-title').textContent, 'db crashed');
  assert.equal($('.cc-link').getAttribute('href'), '/crashes/2');
});

test('CrashCard ignores a slow answer for a container that is no longer shown', async () => {
  const slow = deferred();
  await setup({
    routes: {
      'GET /api/containers/:name/crashes': async (req) => {
        if (req.path.includes('/web/')) {
          await slow.promise;
          return { body: { reports: [crash(1, { title: 'web crashed' })] } };
        }
        return { body: { reports: [crash(2, { container_name: 'db', title: 'db crashed' })] } };
      },
    },
  });
  await wrapper.setProps({ container: { name: 'db', state: 'running' } });
  await settle();
  assert.equal($('.cc-title').textContent, 'db crashed');
  slow.resolve();
  await settle();
  assert.equal($('.cc-title').textContent, 'db crashed', 'the late answer for web was dropped');
});

test('CrashCard refreshes in place when the container changes state, without blanking the card', async () => {
  let reports = [crash(1, { title: 'first crash' })];
  await setup({ routes: { 'GET /api/containers/:name/crashes': () => ({ body: { reports } }) } });
  assert.equal($('.cc-title').textContent, 'first crash');
  assert.equal($('.cc-summary').textContent, 'It ran out of memory.');

  reports = [crash(1, { title: 'first crash' })];
  await wrapper.setProps({ container: { name: 'web', state: 'restarting' } });
  assert.ok($('section'), 'the card stays while it refreshes');
  assert.equal($('.cc-summary').textContent, 'It ran out of memory.', 'same report keeps its summary');
  await settle();

  reports = [crash(2, { title: 'second crash' })];
  await wrapper.setProps({ container: { name: 'web', state: 'exited' } });
  await settle();
  assert.equal($('.cc-title').textContent, 'second crash');
  assert.equal($('.cc-link').getAttribute('href'), '/crashes/2');
  assert.equal(crashLists().length, 3);
});

test('CrashCard disappears when a refresh finds no report any more', async () => {
  let reports = [crash(1)];
  await setup({ routes: { 'GET /api/containers/:name/crashes': () => ({ body: { reports } }) } });
  assert.ok($('section'));
  reports = [];
  await wrapper.setProps({ container: { name: 'web', state: 'running-again' } });
  await settle();
  assert.equal($('section'), null);
  assert.equal(text().includes('Why did it restart?'), false);
});
